
local _KeyValidator = {}

local cjson = require "cjson"
local ratelimits = require "ratelimits"

function _KeyValidator.validate_key(api_key)
    local rprofile = ratelimits.get_ratelimit_default_profile()
    local result =  {}
    result.ratelimit_profile_name =  rprofile 
  
    return result
end
return _KeyValidator