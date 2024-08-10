local _Hook = {}

local cjson = require "cjson"
local http = require "resty.http"
local lrucache = require "resty.lrucache"

_Hook.cache = nil
local function create_token(client_id, client_secret)
    local httpc = http.new()
    local url = _Hook.provider_config.custom_hook_options.token_url
    local grant_type = _Hook.provider_config.custom_hook_options.grant_type

    -- TODO: we support only client_credentials grant type to get token today. when we support
    -- we can parameterize that using grant_type variable value
    local payload = "grant_type="..grant_type
    local value = ngx.encode_base64(client_id .. ":" .. client_secret)
    local headers = {
        ["Accept"] = "*/*",
        ["Content-Type"] = "application/x-www-form-urlencoded",
        ["Authorization"] = "Basic " .. value
    }

    httpc:set_timeeouts(60*1000, 120*1000, 60*1000)
    local res, err = httpc:request_uri(url, {
        method = "POST",
        headers = headers,
        body = payload,
        ssl_verify = true  -- Set to true in production
    })

    if not res then
        ngx.log(ngx.ERR, "Failed to create a custom jwt token: ", err)
        return nil, err
    end

    if res.status ~= 200 then
        ngx.log(ngx.ERR, "Failed to create a custom jwt token, status: ", res.status)
        return nil, res.body
    end

    local token_response = cjson.decode(res.body)
    local access_token = token_response.access_token
    local expires_in = token_response.expires_in

    -- Cache the token in memory for expires_in seconds
    --ngx.ctx[api_key_name] = { token = access_token, expires = ngx.now() + expires_in }

    return access_token, expires_in
end



function _Hook.init_hook(provider_config)
    _Hook.provider_config = provider_config

    -- Create or retrieve the LRU cache from shared memory
    local cache, err = lrucache.new(50)
    if not cache then
        ngx.log(ngx.ERR, "Failed to create custom jwt token cache: ", err)
        return ngx.exit(ngx.HTTP_INTERNAL_SERVER_ERROR)
    end
    _Hook.cache = cache
end

-- Return a provider API key to be used
function _Hook.get_next_key(apiKeyObj)
    local next_key 

    ngx.log(ngx.DEBUG, "hook get_next_key called:")

    -- Attempt to get the token from the LRU cache
    local expires_in
    local access_token, stale = _Hook.cache:get(apiKeyObj.name)
    if not access_token then
        -- Cache miss, generate a new token
        access_token, expires_in = create_token(apiKeyObj.additional_options.client_id, 
                                                apiKeyObj.additional_options.client_secret)
        if not access_token then
            local err = "Failed to generate token for:" .. apiKeyObj.name
            ngx.log(ngx.ERR, err)
            return next_key, err
        end

        -- Cache the token with the appropriate TTL
        _Hook.cache:set(apiKeyObj.name, access_token, expires_in)
        next_key = access_token
    else
        next_key = access_token
    end
    return next_key, nil
end

-- perform any transformation
function _Hook.transform_request(apiKeyObj, api_key)
    ngx.log(ngx.DEBUG, "hook transform_request called:")
    local request_path = ngx.var.uri

    -- custom llm provider (such as azure AI based ones) needs "user" property to be added to /completions, /chat/completions, /embeddings APIs
    -- may be more APIs in the future
    if (request_path:find("/completions") or 
         request_path:find("/embeddings") )then
        -- read body synchronously without blocking nginx event loop
        -- https://github.com/openresty/lua-nginx-module#ngxreqget_body_data
        ngx.req.read_body()
        local body_content = ngx.req.get_body_data()

        -- TODO: nginx may have written the content to a file if the buffer is not enough
        if (not body_content) then
            local body_file = ngx.req.get_body_file()
            if body_file then
                ngx.log(ngx.INFO,"body is in file ", request_path )
                local body_file_handle, err = io.open(body_file, "r")
                if body_file_handle then
                    body_file_handle:seek("set")
                    body_content = body_file_handle:read("*a")
                    body_file_handle:close()
                end
            end
        end
        if (body_content) then 
            local ok, json_body = pcall(cjson.decode, body_content)
            if not ok then
                ngx.log(ngx.ERR, "Failed to decode chat completions request body: ", json_body)
                return ngx.exit(ngx.HTTP_BAD_REQUEST)
            end

            -- add any custom appKey in "user" property as {"appkey": "<appKey>"}
            -- Modify the JSON body by adding a "user" key
            json_body["user"] = "{\"appkey\": \"" .. apiKeyObj.additional_options.app_key .. "\"}"

            -- Encode the modified JSON back to a string
            local new_body_data = cjson.encode(json_body)

            -- Set the modified body as the new request body
            ngx.req.set_body_data(new_body_data)

            -- Set the Content-Length header to the length of the new body
            ngx.req.set_header("Content-Length", #new_body_data)

            ngx.log(ngx.DEBUG, "New body:", string.sub(new_body_data, 1, 256))
        end
        else
            ngx.log(ngx.ERR, "proxy did't find body in request:", request_path)
            ngx.say("error. proxy didn't find body in request")
            return ngx.exit(ngx.HTTP_INTERNAL_SERVER_ERROR)
        end
    else
        ngx.log(ngx.INFO, "hook transform didn't find /completions or /embeddings in request:", request_path)
    end
end


return _Hook