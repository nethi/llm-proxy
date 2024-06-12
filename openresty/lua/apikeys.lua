local cjson = require "cjson"
keyconfig = require "keyconfig"

local _M = {}

-- this is initialized in server init, so shares same objects across workers
local g_shared_ratelimit_profiles = {}
local g_shared_default_profile_name = nil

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
    -- DNS names:  llm-openai.example.com, llm-llmprovider.example.com etc
    -- URL paths:  /llm-openai/v1/chat/completions, //llm-llmproviderit/v1/chat/completions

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


local function get_ratelimit_profile_object(profile_name)
    return g_shared_ratelimit_profiles[profile_name]
end

local function get_ratelimit_profile_object_for_key(api_key)
    local profile_name = g_shared_default_profile_name
    return g_shared_ratelimit_profiles[profile_name]
end

local function dump_request(msg, level)

    ngx.log(level, "Headers "..msg)
    for key, value in pairs(ngx.req.get_headers()) do
       ngx.log(level, key .. ": " .. value)
    end

    local main_domain = extract_first_part_of_dns_host(ngx.var.host)
    ngx.log(ngx.DEBUG, "host:"..(ngx.var.host).." main domain:"..tostring(main_domain))
end

local function validate_api_key()

    local api_key = ngx.req.get_headers()["api-key"]
    if api_key then
        return api_key
    end

    local auth_header = ngx.req.get_headers()["authorization"]
    if auth_header and string.sub(auth_header, 1, 7) == "Bearer " then
        return string.sub(auth_header, 8)
    end

    return nil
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

function _M.load_rate_limit_profiles()
    local limit_req = require "resty.limit.req"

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


    shm_store_base_name = "apikey_ratelimit_store_"
    profiles_len = 0
    if jsonconfig.rate_limiting and jsonconfig.rate_limiting.enabled  then
        for index, profileobj in pairs(jsonconfig.rate_limiting.ratelimit_profiles) do
            local profile_name = profileobj.name

            -- limit the requests under 200 req/sec with a burst of 100 req/sec,
            -- that is, we delay requests under 300 req/sec and above 200
            -- req/sec, and reject any requests exceeding 300 req/sec.

            local lim_profile, err = limit_req.new(shm_store_base_name..profile_name, 
                                            profileobj.rate_per_sec,
                                            profileobj.burst_per_sec)
                                        
            if not lim_profile then
                ngx.log(ngx.ERR,
                        "failed to instantiate a resty.limit.req object: ", err)
                return ngx.exit(500)
            end
            profiles_len = profiles_len + 1
            g_shared_ratelimit_profiles[profile_name] = lim_profile

            if (not g_shared_default_profile_name and profiles_len == 1) or (profileobj.default) then
                g_shared_default_profile_name = profile_name
            end
        end
        if profiles_len <= 0 then
            ngx.log(ngx.ERR, "No valid rate limit profiles configured", err)
            return nil, "No valid rate limit configured"
        end
    end

    return  g_shared_ratelimit_profiles
end

function _M.get_next_api_key(provider_config, key_in_rate_limited_request) 
    local provider_api_keys = provider_config.api_keys

    ngx.log(ngx.DEBUG, "provider="..provider_config.name.." api keys len:"..#provider_api_keys)
    local current_index = global_api_keys_state["current_index"]
    local next_key = provider_api_keys[current_index].api_key

    -- if a key is specified that resulted in rate limit error, skip that and find next
    if (key_in_rate_limited_request) then
        for cindex, keyObj in ipairs(provider_api_keys) do
            if keyObj.api_key == key_in_rate_limited_request then

                local current_index = cindex % #provider_api_keys + 1
                local next_key = provider_api_keys[current_index].api_key
                break
            end
        end

    end

    ngx.log(ngx.DEBUG, "current index="..current_index.." next_key:"..next_key)

    -- increment usage - use "id" field instead of "name" to avoid shared memory dict name limitations
    increment_key_access(provider_config.id, next_key)

    -- increment current_index for next key to pick
    current_index = current_index % #provider_api_keys + 1
    global_api_keys_state["current_index"] = current_index
    return next_key
end

function _M.init_worker_state()
    --local provider_config = keyconfig.get_all_provider_config()

    -- this is worker specific state
    global_api_keys_state["current_index"] = 1

end

function _M.handle_rewrite_request()

    dump_request("retry rewrite request", ngx.DEBUG)
    local api_key = validate_api_key()

    if not api_key then
        ngx.status = ngx.HTTP_UNAUTHORIZED
        ngx.log(ngx.INFO, "API key missing in incoming request")
        return ngx.exit(ngx.HTTP_UNAUTHORIZED)
    end
    ngx.log(ngx.DEBUG, "incoming api key:"..api_key)


    local llm_provider_config, proxy_url, dns_part, path_part = find_provider_from_request()

    if (llm_provider_config) then
        proxy_url = tostring(llm_provider_config.host) .. tostring(proxy_url)
        ngx.log(ngx.DEBUG, "provider=", tostring(llm_provider_config.name), " proxy url=", tostring(proxy_url), 
                        " dns_part=", tostring(dns_part), " path_part=", tostring(path_part))

        -- set proxy_url as target for proxying
        ngx.var.target = proxy_url 
        -- local llm_provider = ngx.var.upstream_name
        local new_key = _M.get_next_api_key(llm_provider_config, nil)

        ngx.req.set_header("API-KEY", new_key)
        ngx.log(ngx.DEBUG, "set target key:"..new_key)
    else
        ngx.log(ngx.ERR, "unable to determine provider from the request:", ngx.var.host, ngx.var.uri)
        return ngx.exit(ngx.HTTP_INTERNAL_SERVER_ERROR)
    end

end


function _M.handle_rewrite_request_retry()

    ngx.log(ngx.INFO, "retry rewrite request")
    dump_request("retry rewrite request", ngx.DEBUG)

    local current_api_key = ngx.req.get_headers()["api-key"]

    local llm_provider_config, proxy_url, dns_part, path_part = find_provider_from_request()

    if (llm_provider_config) then
        local new_key = _M.get_next_api_key(llm_provider_config, current_api_key)
        ngx.log(ngx.INFO, "429 error. Retrying with new key:"..new_key)
        ngx.req.set_header("API-KEY", new_key)
    else
        ngx.log(ngx.ERR, "rewrite - unable to determine provider from the request:", ngx.var.host, ngx.var.uri)
        return ngx.exit(ngx.HTTP_INTERNAL_SERVER_ERROR)
    end
end

function _M.handle_access_request()

    local api_key = ngx.req.get_headers()["api-key"]
    if not api_key then
        ngx.status = ngx.HTTP_UNAUTHORIZED
        ngx.log(ngx.INFO, "API key missing in incoming request")
        return ngx.exit(ngx.HTTP_UNAUTHORIZED)
    end
    ngx.log(ngx.DEBUG, "access lua block - incoming api key:"..api_key)


--[[     local limit_req = require "resty.limit.req"

    -- limit the requests under 200 req/sec with a burst of 100 req/sec,
    -- that is, we delay requests under 300 req/sec and above 200
    -- req/sec, and reject any requests exceeding 300 req/sec.
    local lim, err = limit_req.new("api_key_req_store", 0.25, 0.25)
    if not lim then
        ngx.log(ngx.ERR,
                "failed to instantiate a resty.limit.req object: ", err)
        return ngx.exit(500)
    end ]]

    -- the following call must be per-request.
    -- here we use the remote (IP) address as the limiting key
    --local key = ngx.var.binary_remote_addr
    
    --TODO: we need to make the rate limit profile selection to be based on api_key
    local ratelimit_profile = get_ratelimit_profile_object_for_key(api_key)

    if (ratelimit_profile) then 
        local delay, err = ratelimit_profile:incoming(api_key, true)
        if not delay then
            if err == "rejected" then
                return ngx.exit(429)
            end
            ngx.log(ngx.ERR, "failed to limit req: ", err)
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
    end
end

return _M
