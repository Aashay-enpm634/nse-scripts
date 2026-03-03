-- ftp-anon-checker.nse
-- Author: Aashay Mehta

--import libraries
local nmap      = require "nmap"
local shortport = require "shortport"
local stdnse    = require "stdnse"

-- run on port 21
portrule = shortport.port_or_service(21, "ftp")

local function parse_pasv(resp)
  local h1,h2,h3,h4,p1,p2 = resp:match("%((%d+),(%d+),(%d+),(%d+),(%d+),(%d+)%)")
  return h1.."."..h2.."."..h3.."."..h4, tonumber(p1)*256+tonumber(p2)
end

local function pasv_cmd(ctrl, host, ftp_cmd)
  ctrl:send("PASV\r\n")
  local _, pr = ctrl:receive_lines(1)
  local ds = nmap.new_socket()
  ds:set_timeout(5000)
  ds:connect(host, { number = select(2, parse_pasv(pr)), protocol = "tcp" })
  ctrl:send(ftp_cmd .. "\r\n") ctrl:receive_lines(1)
  local chunks = {}
  repeat local ok, chunk = ds:receive() if ok then chunks[#chunks+1] = chunk end
  until not ok
  ds:close() ctrl:receive_lines(1)
  return table.concat(chunks)
end

-- parse data and attempt anonymous logins. Parse the readme.txt to find the flag as well. The flag pattern has also been mentioned.
action = function(host, port)
  local out = stdnse.output_table()
  local s   = nmap.new_socket()
  s:set_timeout(5000) s:connect(host, port)
  local _, banner = s:receive_lines(1)
  out["Banner"] = banner
  s:send("USER anonymous\r\n") s:receive_lines(1)
  s:send("PASS anonymous@\r\n")
  local _, resp = s:receive_lines(1)
  if not resp:match("^230") then s:close() return "Login FAILED" end
  out["Login"] = "SUCCESS"
  s:send("TYPE I\r\n") s:receive_lines(1)
  s:send("CWD pub\r\n") s:receive_lines(1)
  local readme = pasv_cmd(s, host, "RETR README.txt")
  out["Flag"] = readme:match("ENPM634%b{}") or readme:match("FLAG%b{}") or readme
  s:send("QUIT\r\n") s:close()
  return out
end
