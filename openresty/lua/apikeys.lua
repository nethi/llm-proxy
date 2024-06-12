local _M = {}

local global_api_keys = {"target_key_1", "target_key_2", "target_key_3"}
local global_api_keys_state = {}
global_api_keys_state["current_index"] = 1
global_api_keys_state["target_key_1"] = 1
global_api_keys_state["target_key_2"] = 1
global_api_keys_state["target_key_3"] = 1

function _M.dump_request(msg, level)

    ngx.log(level, "Headers "..msg)
    for key, value in pairs(ngx.req.get_headers()) do
       ngx.log(level, key .. ": " .. value)
    end
end

function _M.validate_api_key()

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

function _M.get_next_api_key() 
    local current_index = global_api_keys_state["current_index"]
    local next_key = global_api_keys[current_index]

    global_api_keys_state[next_key] = global_api_keys_state[next_key] + 1
    current_index = current_index % #global_api_keys + 1
    global_api_keys_state["current_index"] = current_index
    return next_key
end
function _M.get_next_api_key2(except_key) 
    local current_index = global_api_keys_state["current_index"]
    local next_key = global_api_keys[current_index]
    current_index = current_index % #global_api_keys + 1
    global_api_keys_state["current_index"] = current_index


    -- Find the index of the current API-KEY in the list
    local cindex = 1
    for i, key in ipairs(global_api_keys) do
        if key == except_key then
            cindex = i
            break
        end
    end
    
    -- Calculate the next index for the retry
    local next_index = cindex % #global_api_keys + 1
    local new_key = global_api_keys[next_index]
    global_api_keys_state[next_key] = global_api_keys_state[next_key] + 1
    return new_key
end

_M.api_keys = global_api_keys
_M.api_key_state = global_api_key_state
return _M
