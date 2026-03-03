-- smtp-user-enum.nse
-- Author: Aashay Mehta

-- import libraries
local nmap = require "nmap"
local shortport = require "shortport"
local stdnse = require "stdnse"

-- run on smtp
portrule = shortport.port_or_service(25, "smtp")

--retrieve flags
--run vrfy command
action = function(host, port)
  local out = stdnse.output_table()
  local s = nmap.new_socket()
  s:set_timeout(5000)
  s:connect(host, port)

  local _, banner = s:receive_lines(1)
  out["Banner"] = banner

  local found = {}
  for _, user in ipairs({"root", "admin", "flag", "flaguser"}) do
    s:send("VRFY " .. user .. "\r\n")
    local _, resp = s:receive_lines(1)
    if resp and resp:match("^25[02]") then
      table.insert(found, user .. " -> " .. resp)
    end
  end

  out["Valid Users"] = #found > 0 and found or "none"
  s:send("QUIT\r\n")
  s:close()
  return out
end
