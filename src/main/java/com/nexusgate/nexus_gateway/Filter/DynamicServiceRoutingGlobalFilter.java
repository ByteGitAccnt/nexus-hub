package com.nexusgate.nexus_gateway.Filter;

import com.nexusgate.nexus_gateway.Config.DynamicRoutingConfig;
import com.nexusgate.nexus_gateway.Config.GatewayExchangeAttributes;
import com.nexusgate.nexus_gateway.Config.NexusConfig;
import com.nexusgate.nexus_gateway.Dto.ValidServiceDetails;
import com.nexusgate.nexus_gateway.Dto.ValidationResult;

import lombok.extern.slf4j.Slf4j;

import org.springframework.cloud.gateway.filter.GatewayFilterChain;
import org.springframework.cloud.gateway.filter.GlobalFilter;
import org.springframework.cloud.gateway.filter.RouteToRequestUrlFilter;
import org.springframework.cloud.gateway.route.Route;
import org.springframework.cloud.gateway.support.ServerWebExchangeUtils;
import org.springframework.core.Ordered;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

import java.net.URI;
import java.net.SocketTimeoutException;
import java.util.Locale;
import java.util.concurrent.TimeoutException;

@Slf4j
@Component
public class DynamicServiceRoutingGlobalFilter implements GlobalFilter, Ordered {

    private static final String BUSINESS_ENTRY_ROUTE_ID = "business-entry";
    private static final String LOCALHOST = "localhost";
    private static final int ORDER = RouteToRequestUrlFilter.ROUTE_TO_URL_FILTER_ORDER + 1;

    private final DynamicRoutingConfig routingConfig;

    public DynamicServiceRoutingGlobalFilter(NexusConfig nexusConfig) {
        this.routingConfig = nexusConfig.getDynamicRouting();
    }

    @Override
    public Mono<Void> filter(ServerWebExchange exchange, GatewayFilterChain chain) {
        Route route = exchange.getAttribute(ServerWebExchangeUtils.GATEWAY_ROUTE_ATTR);
        if (route == null || !BUSINESS_ENTRY_ROUTE_ID.equals(route.getId())) {
            return chain.filter(exchange);
        }

        ValidationResult validationResult = exchange.getAttribute(
                GatewayExchangeAttributes.API_KEY_VALIDATION_RESULT);
        if (!hasTrustedIdentity(exchange, validationResult)) {
            return reject(exchange, HttpStatus.UNAUTHORIZED);
        }

        ValidServiceDetails service = validationResult.service();
        URI targetUri = parseTargetUri(service.serviceTargetUrl());
        if (targetUri == null || !isAllowedTarget(targetUri)) {
            return reject(exchange, HttpStatus.FORBIDDEN);
        }

        URI requestUri = exchange.getRequest().getURI();
        String requestPath = requestUri.getRawPath();
        if (requestPath == null || !requestPath.startsWith("/")) {
            return reject(exchange, HttpStatus.BAD_GATEWAY);
        }

        URI outboundUri = buildOutboundUri(targetUri, requestPath, requestUri.getRawQuery());
        if (outboundUri == null) {
            return reject(exchange, HttpStatus.BAD_GATEWAY);
        }

        URI previousUrl = exchange.getAttribute(ServerWebExchangeUtils.GATEWAY_REQUEST_URL_ATTR);
        if (previousUrl == null) {
            return reject(exchange, HttpStatus.BAD_GATEWAY);
        }

        ServerWebExchangeUtils.addOriginalRequestUrl(exchange, previousUrl);
        exchange.getAttributes().put(ServerWebExchangeUtils.GATEWAY_REQUEST_URL_ATTR, outboundUri);

        return chain.filter(exchange)
                .onErrorResume(error -> reject(exchange, statusFor(error)));
    }

    private boolean isAllowedTarget(URI targetUri) {
        if (!isLocalhost(targetUri.getHost())) {
            return false;
        }
        if (routingConfig == null || routingConfig.getAllowedOrigins() == null) {
            return false;
        }
        return routingConfig.getAllowedOrigins().stream()
                .map(DynamicServiceRoutingGlobalFilter::parseAllowedOrigin)
                .anyMatch(allowedOrigin -> allowedOrigin != null && sameOrigin(targetUri, allowedOrigin));
    }

    private static boolean hasTrustedIdentity(ServerWebExchange exchange, ValidationResult result) {
        if (!"API_KEY".equals(exchange.getAttribute(GatewayExchangeAttributes.AUTH_MODE))
                || result == null
                || !result.valid()
                || result.apiKeyId() == null
                || result.organizationId() == null
                || result.service() == null
                || result.service().serviceId() == null) {
            return false;
        }

        String organizationId = exchange.getAttribute(GatewayExchangeAttributes.ORGANIZATION_ID);
        String serviceId = exchange.getAttribute(GatewayExchangeAttributes.SERVICE_ID);
        return result.organizationId().toString().equals(organizationId)
                && result.service().serviceId().toString().equals(serviceId);
    }

    private static URI parseTargetUri(String targetUrl) {
        if (targetUrl == null || targetUrl.isBlank()) {
            return null;
        }
        try {
            URI uri = URI.create(targetUrl);
            String scheme = uri.getScheme();
            if (scheme == null
                    || !("http".equalsIgnoreCase(scheme) || "https".equalsIgnoreCase(scheme))
                    || uri.getHost() == null
                    || uri.getUserInfo() != null
                    || uri.getRawQuery() != null
                    || uri.getRawFragment() != null
                    || uri.getPort() < 1) {
                return null;
            }
            return uri;
        } catch (IllegalArgumentException exception) {
            return null;
        }
    }

    private static URI parseAllowedOrigin(String origin) {
        if (origin == null || origin.isBlank()) {
            return null;
        }
        try {
            URI uri = URI.create(origin);
            String scheme = uri.getScheme();
            if (scheme == null
                    || !("http".equalsIgnoreCase(scheme) || "https".equalsIgnoreCase(scheme))
                    || !isLocalhost(uri.getHost())
                    || uri.getUserInfo() != null
                    || uri.getPort() < 1
                    || (uri.getRawPath() != null
                            && !uri.getRawPath().isEmpty()
                            && !"/".equals(uri.getRawPath()))
                    || uri.getRawQuery() != null
                    || uri.getRawFragment() != null) {
                return null;
            }
            return uri;
        } catch (IllegalArgumentException exception) {
            return null;
        }
    }

    private static boolean isLocalhost(String host) {
        return host != null && LOCALHOST.equalsIgnoreCase(host);
    }

    private static boolean sameOrigin(URI target, URI allowed) {
        return target.getScheme().toLowerCase(Locale.ROOT).equals(
                allowed.getScheme().toLowerCase(Locale.ROOT))
                && target.getHost().equalsIgnoreCase(allowed.getHost())
                && target.getPort() == allowed.getPort();
    }

    private static URI buildOutboundUri(URI targetUri, String rewrittenPath, String rawQuery) {
        String targetPath = targetUri.getRawPath();
        if (targetPath == null || targetPath.isEmpty() || "/".equals(targetPath)) {
            targetPath = "";
        } else {
            targetPath = trimTrailingSlashes(targetPath);
        }

        String combinedPath = targetPath + rewrittenPath;
        StringBuilder uri = new StringBuilder()
                .append(targetUri.getScheme())
                .append("://")
                .append(targetUri.getRawAuthority())
                .append(combinedPath);
        if (rawQuery != null) {
            uri.append('?').append(rawQuery);
        }
        try {
            return URI.create(uri.toString());
        } catch (IllegalArgumentException exception) {
            return null;
        }
    }

    private static String trimTrailingSlashes(String path) {
        int end = path.length();
        while (end > 1 && path.charAt(end - 1) == '/') {
            end--;
        }
        return path.substring(0, end);
    }

    private static Mono<Void> reject(ServerWebExchange exchange, HttpStatus status) {
        exchange.getResponse().setStatusCode(status);
        return exchange.getResponse().setComplete();
    }

    private static HttpStatus statusFor(Throwable error) {
        Throwable cause = error;
        while (cause != null) {
            if (cause instanceof TimeoutException
                    || cause instanceof SocketTimeoutException
                    || cause instanceof org.springframework.cloud.gateway.support.TimeoutException) {
                return HttpStatus.GATEWAY_TIMEOUT;
            }
            if (cause instanceof org.springframework.web.server.ResponseStatusException statusException
                    && statusException.getStatusCode().value() == HttpStatus.GATEWAY_TIMEOUT.value()) {
                return HttpStatus.GATEWAY_TIMEOUT;
            }
            cause = cause.getCause();
        }
        return HttpStatus.BAD_GATEWAY;
    }

    @Override
    public int getOrder() {
        return ORDER;
    }
}
