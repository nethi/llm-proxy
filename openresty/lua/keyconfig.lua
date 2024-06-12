local _M = {}

local cjson = require "cjson"


-- contains providers. Should be used as read-only key is provider name and value is provider object with URL, api_keys etc
local provider_config = {}
local provider_len = 0

local function generate_md5_hash(input)
    local resty_md5 = require "resty.md5"
    local resty_string = require "resty.string"

    local md5 = resty_md5:new()
    if not md5 then
        ngx.log(ngx.ERR, "Failed to create md5 object")
        return nil
    end

    md5:update(input)
    local digest = md5:final()
    return resty_string.to_hex(digest)
end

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
            if (not provider.disabled) then 
                -- use provider only if non-empty api_keys
                local akeys = pdata.api_keys
                if type(akeys) == "table" and #akeys > 0 then
                    ngx.log(ngx.DEBUG, "registering provider name:", tostring(pdata.name))
                    pdata.id = provider
                    pdata.uuid = generate_md5_hash(tostring(pdata))
                    provider_config[pdata.name] = pdata
                    provider_len = provider_len + 1

                    for akindex, akvalue in pairs(pdata.api_keys) do
                        akvalue.uuid = generate_md5_hash(tostring(akvalue))
                    end
                else
                    ngx.log(ngx.ERR, "Dropping provider as it doesn't have any api_keys defined:", provider)
                end
            else
                ngx.log(ngx.INFO, "Dropping provider as it is disabled:", provider)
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

function _M.get_apikey_by_uuid(provider_config, uuid) 
    for akindex, akdata in pairs(provider_config.api_keys) do
        if (akdata.uuid == uuid) then
            return akdata
        end
    end
    return nil
end


function _M.get_provider_by_uuid(uuid) 
    for provider, pdata in pairs(provider_config) do
        if (pdata.uuid == uuid) then
            return pdata
        end
    end
    return nil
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