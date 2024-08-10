local cjson = require "cjson"
keyconfig = require "keyconfig"
ratelimits = require "ratelimits"
keyvalidation = require "apikeyvalidation"

local _M = {}

local global_api_keys_state = {}

local function extract_first_part_of_dns_host(host)
    -- Pattern to match IPv4 address
    local ipv4_pattern = "^%d+%.%d+%.%d+%.%d+$"
    -- Pattern to match IPv6 address
    local ipv6_pattern = "^%[[0-9a-fA-F:]+%]$"

   local first_part = null

   if (host) then
        -- Check if the host is an IP address (IPv4 or IPv6)
        if host:match(ipv4_pattern) or host:match(ipv6_pattern) then
            return nil  -- Return nil or an empty string if IP address
        end

        -- Split the host by the dot and return the first part for DNS names
        first_part = host:match("^([^.]+)%.")
    end
    return first_part
end

local function find_provider_from_request()

    -- we can invoke llm proxy using llm provider dns name or using provider name in the url path. Examples
    -- DNS names:  llm-openai.example.com, llm-customit.example.com etc
    -- URL paths:  /llm-openai/v1/chat/completions, //llm-customit/v1/chat/completions

    -- Extract the first part of the path and first part of dns host. we use this to find
    -- llm provider.  if we find a valid provider with fist_dns_part in host name, then we use that
    -- if we find valid provider within first path fragment of the URL, then we can use that.
    -- if we find it in the path, we will always rewrite it, independent of host DNS part.
    local uri = ngx.var.uri
    local first_path = uri:match("^/([^/]+)")
    local first_dns_part = extract_first_part_of_dns_host(ngx.var.host)
    local provider_config
    local valid_dns_part, valid_path_part, valid_provider_config, valid_proxy_path

    valid_proxy_path = uri
    if (first_dns_part) then
        provider_config = keyconfig.get_provider_config(first_dns_part)
        if (provider_config) then 
            valid_dns_part  = first_dns_part 
            valid_provider_config = provider_config
        end
    end
    if (first_path) then
        provider_config = keyconfig.get_provider_config(first_path)
        if (provider_config) then 
            valid_path_part  = first_path 

            -- strip the first path from the URI if we find a valid provider for it.
            valid_proxy_path = uri:gsub("^/[^/]+", "")
            -- prefer to use the provider from dns host name
            if not valid_provider_config then valid_provider_config =  provider_config end
        end
    end    

    -- if there is no provider determined, use the one marked as default
    if ( not valid_provider_config) then 
        valid_provider_config = keyconfig.get_default_provider_config()
    end
    return valid_provider_config, valid_proxy_path, valid_dns_part, valid_path_part

end



local function dump_request(msg, level)

    ngx.log(level, tostring(msg).." : Request data ")
    for key, value in pairs(ngx.req.get_headers()) do
       ngx.log(level, key .. ": " .. value)
    end
    ngx.log(level, "Request URI:", ngx.var.request_uri)
    -- local main_domain = extract_first_part_of_dns_host(ngx.var.host)
    -- ngx.log(ngx.DEBUG, "host:"..(ngx.var.host).." main domain:"..tostring(main_domain))
    
    ngx.log(level, "Current Request URI:", tostring(ngx.var.uri))
    ngx.log(level, "Response status:", tostring(ngx.var.status))
end

local function validate_api_key()

    local api_key = ngx.req.get_headers()["api-key"]
    if api_key then
        return api_key
    end

    local auth_header = ngx.req.get_headers()["authorization"]
    if auth_header then 
        local bvalue =  string.sub(auth_header, 1, 7)
        if string.lower(bvalue) == "bearer " then
           return string.sub(auth_header, 8)
        end
    end
    return nil
end

local function get_current_key_index(provider_id)
    return global_api_keys_state[provider_id].current_index
end
local function increment_current_key_index(provider_id, max_value)
    local provider_state = global_api_keys_state[provider_id]

    provider_state.current_index = provider_state.current_index % max_value + 1
    return  provider_state.current_index 
end

local function increment_key_access(provider_id, api_key)
    --local statskey = "llm-" .. provider_id
    local statskey = provider_id
    local provider_stats = ngx.shared[statskey]
    ngx.log(ngx.DEBUG, "shared dict key:"..statskey.." type:"..type(provider_stats).." provider id:"..provider_id.." key type:"..type(api_key))
    if (provider_stats) then
        provider_stats:incr(api_key, 1, 0)
    else
        ngx.log(ngx.DEBUG, "shared dict for provider is missing. modify nginx.conf and add lua_shared_dict directive", provider_id)
    end
    
end

local function insert_api_key(provider_config, api_key)

    if (provider_config.api_key_mode == "authorization") then
        ngx.req.set_header("Authorization", "Bearer "..api_key)
        ngx.req.clear_header("API-KEY")
    elseif (provider_config.api_key_mode == "header") then
        ngx.req.set_header(provider_config.api_key_header, api_key)
        ngx.req.clear_header("Authorization")
        ngx.req.clear_header("API-KEY")
    else 
        ngx.req.set_header("API-KEY", api_key)
        ngx.req.clear_header("Authorization")
    end
end

function _M.get_next_api_key(provider_config, keyObjInRatelimitedRequest) 
    local provider_api_keys = provider_config.api_keys

    local current_index = get_current_key_index(provider_config.id)
    ngx.log(ngx.INFO, "provider="..provider_config.name.." api keys len:"..#provider_api_keys.." current_index:"..current_index)
    local apiKeyObj = nil

    -- if a key is specified that resulted in rate limit error, skip that and find next
    if (key_in_rate_limited_request) then
        for cindex, keyObj in ipairs(provider_api_keys) do
            if keyObj.name == keyObjInRatelimitedRequest.name then
                current_index = cindex % #provider_api_keys + 1
                apiKeyObj = provider_api_keys[current_index]
                break
            end
        end
    else
        apiKeyObj = provider_api_keys[current_index]
    end

    if  (apiKeyObj == nil) then 
        return nil, "No more available keys"
    end

    local err, next_key

    -- see if custom get_next_key is required
    if (provider_config.custom_hook_impl and provider_config.custom_hook_impl.get_next_key) then
        next_key, err = provider_config.custom_hook_impl.get_next_key(apiKeyObj)
    else
        next_key = apiKeyObj.api_key
    end
    ngx.log(ngx.DEBUG, "current index="..current_index.." next_key:"..tostring(next_key))

    if (next_key) then
        -- increment current_index for next key to pick
        increment_current_key_index(provider_config.id, #provider_api_keys)

        -- increment usage - use "id" field instead of "name" to avoid shared memory dict name limitations
        increment_key_access(provider_config.id, next_key)
    end

    return next_key, apiKeyObj, err
end

function _M.init_worker_state()
    -- global_api_keys_state is worker specific state

    local all_provider_config = keyconfig.get_all_provider_config()
    for provider_name, pdata in pairs(all_provider_config) do
        local provider_state = {}
        provider_state.current_index = 1
        global_api_keys_state[pdata.id] = provider_state

        -- create a hook implementation object, if configured
        -- each nginx worker will do this and have a copy of their own, so any state maintained by each worker is not overwritten by others
        if (pdata.custom_hook) then
            pdata.custom_hook_impl = require(pdata.custom_hook)
            pdata.custom_hook_impl.init_hook(pdata)
        end
    end


end

function _M.handle_request()

    dump_request("rewrite request", ngx.DEBUG)
    local api_key = validate_api_key()

    -- key validation
    if not api_key then
        ngx.status = ngx.HTTP_UNAUTHORIZED
        ngx.log(ngx.INFO, "API key missing in incoming request")
        return ngx.exit(ngx.HTTP_UNAUTHORIZED)
    end
    ngx.log(ngx.DEBUG, "incoming api key:"..api_key)


    local key_validation, err = keyvalidation.validate_key(api_key)
    if (not key_validation) then
        ngx.log(ngx.DEBUG, "Internal error validating API key :"..api_key)
        return ngx.exit(ngx.HTTP_INTERNAL_SERVER_ERROR)
    end 

    -- enforce rate limits(if enabled) - per second rates and minute quotas
    ratelimits.enforce_limits(key_validation.ratelimit_profile_name, api_key, "/internal-incoming-ratelimit-reached")

    -- if not rate limited, continue with next steps
    local llm_provider_config, proxy_url, dns_part, path_part = find_provider_from_request()

    if (llm_provider_config) then
        local full_proxy_url = tostring(llm_provider_config.host) .. tostring(proxy_url)
        ngx.log(ngx.INFO, "provider=", tostring(llm_provider_config.name), " proxy url=", tostring(proxy_url), 
                        " dns_part=", tostring(dns_part), " path_part=", tostring(path_part))

        -- set proxy_url as target for proxying
        ngx.var.target = full_proxy_url 

        -- local llm_provider = ngx.var.upstream_name
        local new_key, apiKeyObj, err = _M.get_next_api_key(llm_provider_config, nil)

        if (not new_key) then 
            if (err) then
                ngx.log(ngx.ERR, "Error while getting API key for request: ", err, llm_provider_config.name, target)
                return ngx.exit(ngx.HTTP_INTERNAL_SERVER_ERROR)                
            else
                ngx.log(ngx.ERR, "API key pool exhausted? ", err," ", llm_provider_config.name, " ", target)
                return ngx.exit(429) 
            end
        end

        local m, err = ngx.re.match(llm_provider_config.host, [[^http[s]?://([^/]+)]])
        if m then
            ngx.var.target_host = m[1]
            ngx.req.set_header("Host", m[1])
        else
            ngx.log(ngx.ERR, "Failed to match target URL: ", err, m, target)
            return ngx.exit(ngx.HTTP_INTERNAL_SERVER_ERROR)
        end

        --ngx.req.set_uri(proxy_url, true)
        insert_api_key(llm_provider_config, new_key)


        ngx.req.set_header("X-Correlation-Id-1", llm_provider_config.uuid)
        ngx.req.set_header("X-Correlation-Id-2", apiKeyObj.uuid)

        ngx.log(ngx.DEBUG, "set target key:"..new_key)

        -- set ctx variables that will be used in 429 retry scenarios handle_rewrite_request_retry()
        ngx.ctx.provider_config = llm_provider_config
        ngx.ctx.apiKeyObj = apiKeyObj
        ngx.ctx.target_url = target

        -- see if custom transform hook is required
        if (llm_provider_config.custom_hook_impl and llm_provider_config.custom_hook_impl.transform_request) then
            llm_provider_config.custom_hook_impl.transform_request(apiKeyObj, new_key)
        end
    else
        ngx.log(ngx.ERR, "unable to determine provider from the request:", ngx.var.host, ngx.var.uri)
        return ngx.exit(ngx.HTTP_INTERNAL_SERVER_ERROR)
    end

end

function _M.handle_incoming_key_ratelimit()
    dump_request("proxy ratelimited request", ngx.DEBUG)
    local args = ngx.req.get_uri_args()
    for key, val in pairs(args) do
        ngx.log(ngx.DEBUG, ""..key..":"..val)
        ngx.header[key] = val
    end
    local response = {}
    local  error = {}
    
    response["error"] = error 
    error["message"] = "Your request has been rate limited by the proxy. Please check the headers and retry later"
    error["type"] = "insufficient_quota"
    error["param"] = nil
    error["code"] = "insufficient_quota"

    local body = cjson.encode(response)
    ngx.header["Content-Type"] ="application/json"
    ngx.status = 429
    return ngx.say(body)
end

function _M.handle_request_retry()

    dump_request("429 received from upstream. retry  request with different key", ngx.DEBUG)

    -- will attempt to use another key if this was a previouly handled request
    local llm_provider_config, apiKeyObj
    local provider_uuid = ngx.req.get_headers()["X-Correlation-Id-1"]
    local apikey_uuid = ngx.req.get_headers()["X-Correlation-Id-2"]

    local llm_provider_config, proxy_url, dns_part, path_part = find_provider_from_request()
    local full_proxy_url = tostring(llm_provider_config.host) .. tostring(proxy_url)
    ngx.log(ngx.INFO, "retry provider=", tostring(llm_provider_config.name), " proxy url=", tostring(proxy_url), 
                    " dns_part=", tostring(dns_part), " path_part=", tostring(path_part))

    if (provider_uuid) then
        llm_provider_config = keyconfig.get_provider_by_uuid(provider_uuid)
        if llm_provider_config and apikey_uuid then
            apiKeyObj = keyconfig.get_apikey_by_uuid(llm_provider_config, apikey_uuid)
        end
    end
    ngx.log(ngx.DEBUG, "llm provider config:", tostring(llm_provider_config), " ", tostring(apiKeyObj) )
    if ( llm_provider_config) then
        local new_key,apiKeyObj, err = _M.get_next_api_key(llm_provider_config, apiKeyObj)
        if (not new_key) then 
            if (err) then
                ngx.log(ngx.ERR, "Error while getting API key for retried request: ", err, llm_provider_config.name, target)
                return ngx.exit(ngx.HTTP_INTERNAL_SERVER_ERROR)                
            else
                ngx.log(ngx.ERR, "API key pool exhausted during retry request? ", err," ", llm_provider_config.name, " ", target)
                return ngx.exit(429) 
            end
        end
        insert_api_key(llm_provider_config, new_key)

        ngx.log(ngx.DEBUG, "set retried target key:"..new_key)   

        ngx.var.target = full_proxy_url
        ngx.log(ngx.DEBUG, "retried target url:"..tostring(ngx.var.target))   

    end

end

return _M
