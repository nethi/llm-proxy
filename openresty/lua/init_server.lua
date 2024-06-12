keyconfig = require "keyconfig"
apikeys = require "apikeys"

-- load llm provider config
local providers, errmsg = keyconfig.load_config()
if providers == nil then
    ngx.log(ngx.ERR, "Failed to process configuration.", errmsg )
    ngx.exit(ngx.ERROR)
end

-- initialize ratel limit profiles
apikeys.load_rate_limit_profiles()
