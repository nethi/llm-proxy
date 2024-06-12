local _M = {}

local cjson = require "cjson"


-- contains providers. Should be used as read-only key is provider name and value is provider object with URL, api_keys etc
local provider_config = {}
local provider_len = 0

function _M.load_config() 
    local path = ngx.config.prefix() .. "/../conf/llm-provider-api-keys.json"
    local file = io.open(path, "r")

    if not file then
        ngx.log(ngx.ERR, "Could not open file: ", path)
        return nil, "Could not open file"
    end
    local content = file:read("*a")
    file:close()

    local jsonconfig, err = cjson.decode(content)
    if not jsonconfig then
        ngx.log(ngx.ERR, "Error parsing provider api keys json ", err)
        return nil, "Error parsing provider api keys json "
    end


    provider_len = 0
    if jsonconfig.providers then
        for provider, pdata in pairs(jsonconfig.providers) do
            -- use provider only if non-empty api_keys
            local akeys = pdata.api_keys
            if type(akeys) == "table" and #akeys > 0 then
                ngx.log(ngx.DEBUG, "registering provider name:", tostring(pdata.name))
                pdata.id = provider
                provider_config[pdata.name] = pdata
                provider_len = provider_len + 1
            else
                ngx.log(ngx.ERR, "Dropping provider as it doesn't have any api_keys defined:", provider)
            end
        end
    end


    if provider_len <= 0 then
        ngx.log(ngx.ERR, "No valid providers configured", err)
        return nil, "No valid providers configured"
    end
    return provider_config

end

function _M.get_default_provider_config()
    for provider_name, pdata in pairs(provider_config) do
        if (pdata.default) then
            return pdata
        end
    end
    return null
end     

function _M.get_provider_config(provider_name)
    return provider_config[provider_name]
end     
function _M.get_all_provider_config()
    return provider_config
end    
function _M.get_provider_count()
    return provider_len
end    


return _M