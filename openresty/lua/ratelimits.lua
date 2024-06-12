local cjson = require "cjson"


local _M = {}

_M.enabled = false

-- this is initialized in server init, so shares same objects across workers
local g_shared_ratelimit_profiles = {}
local g_shared_default_profile_name = nil


function _M.get_ratelimit_profile_object(profile_name)
    return g_shared_ratelimit_profiles[profile_name]
end

function _M.get_ratelimit_default_profile()
    return g_shared_default_profile_name
end

function _M.is_enabled() 
    return _M.enabled
end

function _M.load_rate_limit_profiles()
    local limit_req = require "resty.limit.req"
    local limit_quota = require "resty.limit.count"
    local limit_traffic = require "resty.limit.traffic"


    local path = ngx.config.prefix() .. "/../conf/llm-proxy-api-keys.json"
    local file = io.open(path, "r")

    if not file then
        ngx.log(ngx.ERR, "Could not open file: ", path)
        return nil, "Could not open file"
    end
    local content = file:read("*a")
    file:close()

    local jsonconfig, err = cjson.decode(content)
    if not jsonconfig then
        ngx.log(ngx.ERR, "Error parsing proxy api keys json ", err)
        return nil, "Error parsing proxy api keys json "
    end


    -- -- shared dict for lua ratel imit profiles - these shuould be defined in nginx.conf
    -- lua_shared_dict apikey_ratelimit_rate_low 100m;
    -- lua_shared_dict apikey_ratelimit_rate_medium 100m;
    -- lua_shared_dict apikey_ratelimit_rate_high 100m;
    -- lua_shared_dict apikey_ratelimit_quota_low 100m;
    -- lua_shared_dict apikey_ratelimit_quota_medium 100m;
    -- lua_shared_dict apikey_ratelimit_quota_high 100m;
    shm_store_base_name = "apikey_ratelimit"
    profiles_len = 0
    if jsonconfig.rate_limiting and jsonconfig.rate_limiting.enabled then

        for index, profileobj in pairs(jsonconfig.rate_limiting.ratelimit_profiles) do
            local profile_name = profileobj.name

            -- limit the requests under 200 req/sec with a burst of 100 req/sec,
            -- that is, we delay requests under 300 req/sec and above 200
            -- req/sec, and reject any requests exceeding 300 req/sec.

            local lim_profile, err = limit_req.new(shm_store_base_name.."_rate_"..profile_name, 
                                            profileobj.rate_per_sec,
                                            profileobj.burst_per_sec)
            if not lim_profile then
                ngx.log(ngx.ERR,
                        "failed to instantiate a resty.limit.req object for rate: ", err)
                return ngx.exit(500)
            end
            local quota_profile, err = limit_quota.new(shm_store_base_name.."_quota_"..profile_name, 
                                                profileobj.quota_per_min,
                                                60)

            if not quota_profile then
                ngx.log(ngx.ERR,
                        "failed to instantiate a resty.limit.count object for quota: ", err)
                return ngx.exit(500)
            end

            profiles_len = profiles_len + 1
            g_shared_ratelimit_profiles[profile_name] = { lim_profile, quota_profile }

            if (not g_shared_default_profile_name and profiles_len == 1) or (profileobj.default) then
                g_shared_default_profile_name = profile_name
            end
        end
        if profiles_len <= 0 then
            ngx.log(ngx.ERR, "No valid rate limit profiles configured", err)
            return nil, "No valid rate limit configured"
        end

        _M.enabled = jsonconfig.rate_limiting.enabled
    end

    return  g_shared_ratelimit_profiles
end

function _M.enforce_limits(ratelimit_profile_name, api_key, internal_redirect_url)
    if (not _M.enabled) then
        ngx.log(ngx.DEBUG, "Ratelimiting is disabled by configuration")
        return 
    end

    local limit_traffic = require "resty.limit.traffic"

    --TODO: we need to make the rate limit profile selection to be based on api_key
    local ratelimit_profile = _M.get_ratelimit_profile_object(ratelimit_profile_name)

    if (ratelimit_profile) then 
        --local delay, err = ratelimit_profile:incoming(api_key, true
        -- ratelimit_profile is a dictionary of two limiters { rate_limiter, quota_limiter}
        local keys = {api_key, api_key}
        local states = {}
        local delay, err = limit_traffic.combine(ratelimit_profile, keys, states)
        if not delay then
 
            if err == "rejected" then
                ngx.log(ngx.DEBUG, "Rate limit enforced. Returning 429")
                -- setting headers and responding with 429 here conflicts with proxy_pass 429 handling. so, we  do
                -- an internal redirect to passed redirect url.

                --ngx.header["LlmProxy-RateLimit-PerSecLimit"] = (ratelimit_profile[1].rate/1000) or 0
                --ngx.header["LlmProxy-RateLimit-PerSecRemaining"] = (states[1]) or 0
                --ngx.header["LlmProxy-RateLimit-Limit"] = (ratelimit_profile[2].limit) or 0
                --ngx.header["LlmProxy-RateLimit-Remaining"] = (states[2]) or 0

                -- this is for 429 error handler page to distinguish incoming rate limit errors from upstream rate limit errors
                -- ngx.req.set_header("X-RateLimit-Incoming-Enforced", "custom")
                -- ngx.status = 429
                -- return ngx.exit(429)

                local args = {}
                args["LlmProxy-RateLimit-PerSecLimit"] = (ratelimit_profile[1].rate/1000) or 0
                args["LlmProxy-RateLimit-PerSecRemaining"] = (states[1]) or 0
                args["LlmProxy-RateLimit-Limit"] = (ratelimit_profile[2].limit) or 0
                args["LlmProxy-RateLimit-Remaining"] = (states[2]) or 0
                return ngx.exec(internal_redirect_url, args)
            end
            ngx.log(ngx.ERR, "failed to limit traffic: ", err)
            return ngx.exit(500)
        end

        if delay >= 0.001 then
            -- the 2nd return value holds the number of excess requests
            -- per second for the specified key. for example, number 31
            -- means the current request rate is at 231 req/sec for the
            -- specified key.
            local excess = err

            -- the request exceeding the 200 req/sec but below 300 req/sec,
            -- so we intentionally delay it here a bit to conform to the
            -- 200 req/sec rate.
            ngx.sleep(delay)
        end

        -- TODO: add response headers in successful scenarios also
        -- ngx.header["LlmProxy-RateLimit-PerSecLimit"] = (ratelimit_profile[1].rate/1000) or 0
        -- ngx.header["LlmProxy-RateLimit-PerSecRemaining"] = (states[1]) or 0
        -- ngx.header["LlmProxy-RateLimit-Limit"] = (ratelimit_profile[2].limit) or 0
        -- ngx.header["LlmProxy-RateLimit-Remaining"] = (states[2]) or 0    

    end

end

return _M