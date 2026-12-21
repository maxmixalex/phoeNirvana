-- SPDX-License-Identifier: MIT
-- Ordinary TI Lua API fixture. It never hooks or invokes native internals.
-- The initial on.restore message deliberately distinguishes an unsaved input
-- from a document whose state was actually restored and checked.
platform.apiLevel = '2.0'

local payload = ''
local revision = 0
local saves = 0
local checksum = 1
local restored = 'No saved state restored'
local status = 'Choose a payload, then use normal Save.'
local pattern = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz+-'

local function adler(text)
    local a, b = 1, 0
    for i = 1, #text do
        a = (a + string.byte(text, i)) % 65521
        b = (b + a) % 65521
    end
    return b * 65536 + a
end

local function prepare(bytes)
    payload = string.rep(pattern, math.floor(bytes / #pattern)) ..
        string.sub(pattern, 1, bytes % #pattern)
    checksum = adler(payload)
    revision = revision + 1
    status = 'Ready: ' .. #payload .. ' bytes; save normally.'
    document.markChanged()
    platform.window:invalidate()
end

function on.charIn(key)
    local sizes = {s=1024, a=65536, l=131072, m=262144, b=524288, h=1048576, z=0}
    if sizes[key] then prepare(sizes[key]) end
end

function on.save()
    saves = saves + 1
    return {kind='phoeNirvana ordinary Lua state v1', revision=revision,
        bytes=#payload, checksum=checksum, payload=payload,
        nested={version=1, labels={'alpha','beta','gamma'}, enabled=true}}
end

function on.restore(state)
    if type(state)=='table' and state.kind=='phoeNirvana ordinary Lua state v1' and
        type(state.payload)=='string' and state.bytes==#state.payload and
        state.checksum==adler(state.payload) and type(state.nested)=='table' and
        state.nested.version==1 and state.nested.enabled==true and
        type(state.nested.labels)=='table' and state.nested.labels[3]=='gamma' then
        payload=state.payload;revision=state.revision;checksum=state.checksum
        restored='RESTORED OK: '..#payload..' bytes'
        status='Saved revision '..revision..' verified.'
    else
        restored='RESTORE FAILED: incomplete state'
        status='Keep this file as failure evidence.'
    end
end

function on.paint(gc)
    gc:setColorRGB(255,255,255)
    gc:fillRect(0,0,platform.window:width(),platform.window:height())
    gc:setColorRGB(0,0,0)
    gc:setFont('sansserif','r',10)
    local lines={
        'Lua save state - ordinary API fixture',
        restored,
        'Payload: '..#payload..' B   Revision: '..revision,
        'Adler32: '..string.format('%08X',checksum),
        'on.save calls this session: '..saves,
        status,
        's=1K a=64K l=128K m=256K',
        'b=512K h=1M z=empty',
        'Ctrl+S / Save As, then close and reopen.'}
    for i=1,#lines do gc:drawString(lines[i],4,4+(i-1)*19,'top') end
end
