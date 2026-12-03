-- Marks requests whose Authorization carries this host's placeholder, so the
-- wrapped credential_injector replaces it with the real value. Requests
-- without the placeholder (no credentials, or any other value) pass through
-- unchanged.
--
-- The placeholder comes from the route's metadata (one per intercepted host).
-- Accepted forms: "Bearer <p>", "token <p>", and "Basic base64(<user>:<p>)".

local MARK = "x-devsy-credential-swap"
local NAMESPACE = "devsy.credential_proxy"

local B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

local function b64decode(s)
  s = s:gsub("[^" .. B64 .. "=]", "")
  return (s:gsub(".", function(c)
    if c == "=" then return "" end
    local n, bits = B64:find(c, 1, true) - 1, ""
    for i = 6, 1, -1 do bits = bits .. (n % 2 ^ i - n % 2 ^ (i - 1) > 0 and "1" or "0") end
    return bits
  end):gsub("%d%d%d?%d?%d?%d?%d?%d?", function(byte)
    if #byte ~= 8 then return "" end
    local c = 0
    for i = 1, 8 do c = c + (byte:sub(i, i) == "1" and 2 ^ (8 - i) or 0) end
    return string.char(c)
  end))
end

local function presented(auth)
  local scheme, value = auth:match("^%s*(%S+)%s+(%S+)%s*$")
  if not scheme then return nil end
  scheme = scheme:lower()
  if scheme == "bearer" or scheme == "token" then return value end
  if scheme == "basic" then
    return b64decode(value):match("^[^:]*:(.*)$")
  end
  return nil
end

function envoy_on_request(handle)
  local headers = handle:headers()
  -- Never trust a mark the client set itself.
  headers:remove(MARK)
  local placeholder = handle:metadata():get("placeholder")
  local auth = headers:get("authorization")
  local swapped = placeholder ~= nil and auth ~= nil and presented(auth) == placeholder
  if swapped then
    headers:add(MARK, "1")
  end
  handle:streamInfo():dynamicMetadata():set(NAMESPACE, "swapped", swapped and "yes" or "no")
end
