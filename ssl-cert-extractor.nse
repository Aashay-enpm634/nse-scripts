-- ssl-cert-extractor.nse
-- Author: Aashay Mehta

-- import libraries
local shortport = require "shortport"
local stdnse = require "stdnse"
local sslcert = require "sslcert"

-- run on SSL ports
portrule = shortport.ssl

--retrieve flag
action = function(host, port)
  local out = stdnse.output_table()
  local status, cert = sslcert.getCertificate(host, port)
  if not status then return "Could not retrieve cert" end

  for k, v in pairs(cert.subject) do
    out[k] = tostring(v)
    local flag = tostring(v):match("ENPM634%b{}") or tostring(v):match("FLAG%b{}")
    if flag then out["*** FLAG ***"] = flag end
  end

  return out
end
