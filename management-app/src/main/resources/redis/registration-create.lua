if redis.call('EXISTS', KEYS[1]) == 1 then
    return 0
end

local ttl = tonumber(ARGV[1])
if not ttl or ttl ~= 180 then
    return redis.error_reply('invalid registration challenge TTL')
end

for i = 2, #ARGV, 2 do
    redis.call('HSET', KEYS[1], ARGV[i], ARGV[i + 1])
end
redis.call('EXPIRE', KEYS[1], ttl)
return 1
