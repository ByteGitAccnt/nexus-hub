if redis.call('EXISTS', KEYS[1]) == 0 then
    return {'MISSING', ''}
end
if redis.call('TTL', KEYS[1]) <= 0 then
    return {'EXPIRED', ''}
end
if redis.call('HGET', KEYS[1], 'purpose') ~= ARGV[1] then
    return {'WRONG_PURPOSE', ''}
end
if redis.call('HGET', KEYS[1], 'status') ~= 'PENDING' then
    return {'NOT_PENDING', redis.call('HGET', KEYS[1], 'status') or ''}
end
local attempts = tonumber(redis.call('HGET', KEYS[1], 'attemptCount')) or 0
if attempts >= tonumber(ARGV[2]) then
    redis.call('HSET', KEYS[1], 'status', 'LOCKED')
    return {'LOCKED', 'LOCKED'}
end
redis.call('HSET', KEYS[1], 'status', 'PROCESSING', 'processingToken', ARGV[3])
return {'CLAIMED', 'PROCESSING'}
