package com.nexusgate.nexus_gateway.Config;

import lombok.Data;

import java.util.List;

@Data
public class DynamicRoutingConfig {

    private List<String> allowedOrigins = List.of();
}
