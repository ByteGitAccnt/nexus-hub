if redis.call('EXISTS', KEYS[1]) == 0 then
    return {'MISSING'}
end

local ttl = redis.call('TTL', KEYS[1])
if ttl <= 0 then
    return {'EXPIRED'}
end

local purpose = redis.call('HGET', KEYS[1], 'purpose')
if purpose ~= ARGV[1] then
    return {'WRONG_PURPOSE'}
end

local status = redis.call('HGET', KEYS[1], 'status')
if status == 'LOCKED' then
    return {'LOCKED'}
end
if status ~= 'PENDING' then
    return {'NOT_PENDING'}
end

local attempts = tonumber(redis.call('HGET', KEYS[1], 'attemptCount')) or 0
if attempts >= tonumber(ARGV[2]) then
    return {'LOCKED'}
end

return {
    'READY',
    redis.call('HGET', KEYS[1], 'challengeId') or '',
    redis.call('HGET', KEYS[1], 'organizationName') or '',
    redis.call('HGET', KEYS[1], 'organizationSlug') or '',
    redis.call('HGET', KEYS[1], 'adminName') or '',
    redis.call('HGET', KEYS[1], 'adminEmail') or '',
    redis.call('HGET', KEYS[1], 'adminPasswordHash') or '',
    redis.call('HGET', KEYS[1], 'otpHash') or '',
    tostring(attempts),
    redis.call('HGET', KEYS[1], 'createdAt') or '',
    redis.call('HGET', KEYS[1], 'expiresAt') or ''
}
