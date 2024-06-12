-- make sure all modules are successfully loaded, otherwise fail
keyconfig = require "keyconfig"
ratelimits = require "ratelimits"
apikeys = require "apikeys"


-- load llm provider config
local providers, errmsg = keyconfig.load_config()
if providers == nil then
    ngx.log(ngx.ERR, "Failed to process configuration.", errmsg )
    ngx.exit(ngx.ERROR)
end

ngx.log(ngx.INFO, "package path:", package.path)
ngx.log(ngx.INFO, "package cpath:", package.cpath)

-- initialize ratel limit profiles
ratelimits.load_rate_limit_profiles()

