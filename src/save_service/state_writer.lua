-- SPDX-License-Identifier: MIT
-- The build strips whole comment lines and redundant whitespace to fit the
-- fixed CM24 resource. Use single-line quoted strings only.
-- o = output fragments, p = paths to previously written objects,
-- e = lazily built byte escapes, u = bytes unsafe in Lua or XML.
local o,p,e,u,c,d,t,F = {"local s,z\n"}, {}, {}, '[%z\1-\31"\\<>&\127-\255]', table.concat, 1024, type, string.format
local function a(x)
    o[#o+1] = x
end

-- Write string values directly to o in bounded chunks. Keys must be
-- concatenated and quoted here. gsub uses the escape table in native code.
local function q(x,f)
    if t(x)~="string" then
        -- The guest's %.17g can turn 1048576 into 1048575.999999999.
        -- Prefer the standard literal when it parses back exactly. Use
        -- extended precision for nearby keys that would otherwise merge.
        return t(x)~="number" and tostring(x)
            or x-x==0 and ((x.."")+0==x and x or F("%.17g",x))
            or (x>0 and 1 or x<0 and -1 or 0).."/0"
    end
    if x:find(u) then
        if not e.A then
            for i=0,255 do
                e[string.char(i)] = F("\\%03d",i)
            end
        end
        for i=1,#x,d do
            f[#f+1] = x:sub(i,i+d-1):gsub(u,e)
        end
        x=f~=o and c(f) or ""
    end
    return f==o and x or '"'..x..'"'
end

local function w(k,x,r)
    if p[x] then
        x = p[x]
    elseif t(x)=="table" then
        p[x] = k
        a(k.."={}\n")
        for i,v in pairs(x) do
            w(k.."["..q(i,{}).."]",v,"")
        end
        return
    elseif t(x)=="string" then
        p[x] = k
        -- Fold exact equal halves only.
        while #x>=d do
            local y = x:sub(1,#x/2)
            if y~=x:sub(#x/2+1) then break end
            x,r = y,r.."z=z..z\n"
        end
        a'z="'
        a(q(x,o))
        a('"\n'..r)
        x = "z"
    else
        x = q(x)
    end
    a(k.."="..x.."\n")
end
w("s",...,"")
a"return s"
return c(o)
