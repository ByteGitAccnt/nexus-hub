if redis.call('EXISTS', KEYS[1]) == 0 then
    return {'MISSING', '0', ''}
end

if redis.call('TTL', KEYS[1]) <= 0 then
    return {'EXPIRED', '0', ''}
end
if redis.call('HGET', KEYS[1], 'purpose') ~= ARGV[1] then
    return {'WRONG_PURPOSE', '0', ''}
end
local attempts = tonumber(redis.call('HGET', KEYS[1], 'attemptCount')) or 0
if redis.call('HGET', KEYS[1], 'status') ~= 'PENDING' then
    return {'NOT_PENDING', tostring(attempts), redis.call('HGET', KEYS[1], 'status') or ''}
end
local maximum = tonumber(ARGV[2])
if attempts >= maximum then
    redis.call('HSET', KEYS[1], 'status', 'LOCKED')
    return {'LOCKED', tostring(attempts), 'LOCKED'}
end

attempts = redis.call('HINCRBY', KEYS[1], 'attemptCount', 1)
local status = 'PENDING'
if attempts >= maximum then
    status = 'LOCKED'
    redis.call('HSET', KEYS[1], 'status', status)
end
return {'RECORDED', tostring(attempts), status}
