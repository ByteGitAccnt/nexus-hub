if redis.call('EXISTS', KEYS[1]) == 0 then
    return 0
end
if redis.call('HGET', KEYS[1], 'challengeId') ~= ARGV[1]
        or redis.call('HGET', KEYS[1], 'purpose') ~= ARGV[2]
        or redis.call('HGET', KEYS[1], 'status') ~= 'PENDING' then
    return 0
end
redis.call('DEL', KEYS[1])
return 1
