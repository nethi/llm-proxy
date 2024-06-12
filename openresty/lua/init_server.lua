keyconfig = require "keyconfig"

local providers, errmsg = keyconfig.load_config()
if providers == nil then
    ngx.log(ngx.ERR, "Failed to process configuration.", errmsg )
    ngx.exit(ngx.ERROR)
end
