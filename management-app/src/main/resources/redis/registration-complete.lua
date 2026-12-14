if redis.call('EXISTS', KEYS[1]) == 0 then
    return 0
end
if redis.call('HGET', KEYS[1], 'status') ~= 'PROCESSING'
        or redis.call('HGET', KEYS[1], 'processingToken') ~= ARGV[1] then
    return 0
end
redis.call('DEL', KEYS[1])
return 1
