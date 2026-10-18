-- Wireshark dissector for the P2PCN peer wire protocol (spec section 7.1).
--
-- Frame: uint32 big-endian length (type byte + payload), uint8 type, payload.
-- length == 0 is a KEEPALIVE with no type byte.
--
--   type 0 HANDSHAKE  "P2PCN1" (6) + info_hash (32) + peer_id (20)
--   type 1 BITFIELD   ceil(num_pieces / 8) bytes, piece 0 = MSB of byte 0
--   type 2 REQUEST    uint32 piece index
--   type 3 PIECE      uint32 piece index + piece bytes
--   type 4 HAVE       uint32 piece index
--
-- Registered on TCP port 6881.  Messages are reassembled across TCP segments
-- with dissect_tcp_pdus, so a 256 KiB PIECE split over many segments shows up
-- as one message, and several small messages in one segment are each shown.
--
-- Load it:
--   tshark -X lua_script:evidence/p2pcn.lua -r pcaps/peerwire.pcapng -Y p2pcn
--   wireshark -X lua_script:evidence/p2pcn.lua pcaps/peerwire.pcapng
-- or copy it into the personal Lua plugins folder
-- (Help > About Wireshark > Folders > Personal Lua Plugins) and restart.
-- Filter fields: p2pcn.length p2pcn.type p2pcn.keepalive p2pcn.tag
--   p2pcn.info_hash p2pcn.peer_id p2pcn.bitfield p2pcn.bitfield_set
--   p2pcn.index p2pcn.piece_data p2pcn.piece_len p2pcn.truncated
--
-- Captures cut by a snaplen (pcaps/transit_loss5.pcapng, tcpdump -s 96) are
-- not decoded past the captured bytes: such segments carry a
-- "[truncated capture: N of M bytes]" item (p2pcn.truncated) instead.

local PORT = 6881
local MAX_FRAME_LEN = 262144 + 16
local HEADER_LEN = 4
local TAG_LEN, INFO_HASH_LEN, PEER_ID_LEN = 6, 32, 20
local HANDSHAKE_PAYLOAD = TAG_LEN + INFO_HASH_LEN + PEER_ID_LEN

local MSG_NAMES = {
    [0] = "HANDSHAKE",
    [1] = "BITFIELD",
    [2] = "REQUEST",
    [3] = "PIECE",
    [4] = "HAVE",
}

local p2pcn = Proto("p2pcn", "P2PCN Peer Wire Protocol")

local f = p2pcn.fields
f.length     = ProtoField.uint32("p2pcn.length", "Length", base.DEC, nil, nil,
                                 "Bytes after the length field (type + payload)")
f.type       = ProtoField.uint8("p2pcn.type", "Type", base.DEC, MSG_NAMES)
f.keepalive  = ProtoField.bool("p2pcn.keepalive", "Keepalive")
f.tag        = ProtoField.string("p2pcn.tag", "Protocol tag")
f.info_hash  = ProtoField.bytes("p2pcn.info_hash", "Info hash")
f.peer_id    = ProtoField.bytes("p2pcn.peer_id", "Peer ID")
f.bitfield   = ProtoField.bytes("p2pcn.bitfield", "Bitfield")
f.bitfield_set = ProtoField.uint32("p2pcn.bitfield_set", "Pieces held (bits set)")
f.index      = ProtoField.uint32("p2pcn.index", "Piece index")
f.piece_data = ProtoField.none("p2pcn.piece_data", "Piece data")
f.piece_len  = ProtoField.uint32("p2pcn.piece_len", "Piece data length")
f.truncated  = ProtoField.bool("p2pcn.truncated", "Not decoded: payload cut by the capture snaplen")

local ef_malformed = ProtoExpert.new("p2pcn.malformed", "Malformed P2PCN message",
                                     expert.group.MALFORMED, expert.severity.ERROR)
local ef_too_long = ProtoExpert.new("p2pcn.too_long",
                                    "Frame length exceeds 262160; peers close the connection",
                                    expert.group.MALFORMED, expert.severity.ERROR)
local ef_unknown = ProtoExpert.new("p2pcn.unknown_type", "Unknown message type",
                                   expert.group.PROTOCOL, expert.severity.WARN)
p2pcn.experts = { ef_malformed, ef_too_long, ef_unknown }

-- Info column: the first P2PCN message of a frame replaces TCP's summary, every
-- later one is appended after ", ".  TCP may call this dissector several times
-- for one frame (a reassembled PDU, then the bytes that follow it) and sets a
-- column fence in between, so a per-call counter cannot tell "first" from
-- "later".  Instead remember the column text this dissector last wrote: if the
-- column still holds exactly that text for the same frame, we are continuing
-- the same dissection; anything else (a new frame, or Wireshark re-dissecting
-- the frame from scratch) starts over.
local info_frame, info_text = nil, nil

local function set_info(pinfo, text)
    local col = pinfo.cols.info
    if info_frame == pinfo.number and tostring(col) == info_text then
        col:append(", " .. text)
    else
        col:set(text)
    end
    info_frame, info_text = pinfo.number, tostring(col)
end

local function popcount(range)
    local count = 0
    for i = 0, range:len() - 1 do
        local v = range(i, 1):uint()
        while v > 0 do
            count = count + (v % 2)
            v = math.floor(v / 2)
        end
    end
    return count
end

local function short_hex(range)
    return range:bytes():tohex(true):sub(1, 8) .. "..."
end

-- Total PDU length (header + body) for dissect_tcp_pdus.
local function get_pdu_len(tvb, pinfo, offset)
    local length = tvb(offset, HEADER_LEN):uint()
    if length > MAX_FRAME_LEN then
        -- Not a valid frame: hand the rest of this segment to the PDU
        -- dissector to flag it instead of waiting for gigabytes of data.
        return tvb:len() - offset
    end
    return HEADER_LEN + length
end

local function expect_payload(item, pinfo, payload_len, wanted, name)
    if payload_len ~= wanted then
        item:add_proto_expert_info(ef_malformed, string.format(
            "%s payload is %d bytes, expected %d", name, payload_len, wanted))
        item:append_text(", " .. name .. " [malformed]")
        set_info(pinfo, name .. " [malformed]")
        return false
    end
    return true
end

local function dissect_pdu(tvb, pinfo, tree)
    pinfo.cols.protocol:set("P2PCN")
    local length = tvb(0, HEADER_LEN):uint()
    local item = tree:add(p2pcn, tvb())
    item:add(f.length, tvb(0, HEADER_LEN))

    if length > MAX_FRAME_LEN then
        item:add_proto_expert_info(ef_too_long)
        item:append_text(string.format(", INVALID length=%d", length))
        set_info(pinfo, string.format("INVALID length=%d", length))
        return tvb:len()
    end

    if length == 0 then
        item:add(f.keepalive, tvb(0, HEADER_LEN), true)
        item:append_text(", KEEPALIVE")
        set_info(pinfo, "KEEPALIVE")
        return tvb:len()
    end

    local mtype = tvb(4, 1):uint()
    item:add(f.type, tvb(4, 1))
    local name = MSG_NAMES[mtype]
    local payload_len = length - 1
    local text

    if name == nil then
        item:add_proto_expert_info(ef_unknown, string.format("Unknown message type %d", mtype))
        text = string.format("UNKNOWN type=%d len=%d", mtype, length)

    elseif mtype == 0 then
        if not expect_payload(item, pinfo, payload_len, HANDSHAKE_PAYLOAD, name) then
            return tvb:len()
        end
        local tag = tvb(5, TAG_LEN)
        local info_hash = tvb(5 + TAG_LEN, INFO_HASH_LEN)
        local peer_id = tvb(5 + TAG_LEN + INFO_HASH_LEN, PEER_ID_LEN)
        item:add(f.tag, tag)
        item:add(f.info_hash, info_hash)
        item:add(f.peer_id, peer_id)
        text = string.format("HANDSHAKE tag=%s info_hash=%s peer_id=%s",
                             tag:string(), short_hex(info_hash), short_hex(peer_id))

    elseif mtype == 1 then
        local nset = 0
        if payload_len > 0 then
            local bits = tvb(5, payload_len)
            item:add(f.bitfield, bits)
            nset = popcount(bits)
            item:add(f.bitfield_set, bits, nset):set_generated()
        end
        text = string.format("BITFIELD bytes=%d set=%d", payload_len, nset)

    elseif mtype == 2 or mtype == 4 then
        if not expect_payload(item, pinfo, payload_len, 4, name) then
            return tvb:len()
        end
        local index = tvb(5, 4)
        item:add(f.index, index)
        text = string.format("%s idx=%d", name, index:uint())

    else -- mtype == 3, PIECE
        if payload_len < 4 then
            expect_payload(item, pinfo, payload_len, 4, name)
            return tvb:len()
        end
        local index = tvb(5, 4)
        local data_len = payload_len - 4
        item:add(f.index, index)
        if data_len > 0 then
            item:add(f.piece_data, tvb(9, data_len))
                :append_text(string.format(" (%d bytes)", data_len))
        end
        item:add(f.piece_len, tvb(5, 4), data_len):set_generated()
        text = string.format("PIECE idx=%d len=%d", index:uint(), data_len)
    end

    item:append_text(", " .. text)
    set_info(pinfo, text)
    return tvb:len()
end

-- Snaplen handling.  A segment cut by the capture (e.g. tcpdump -s 96) has lost
-- payload bytes, so TCP cannot reassemble across it and its first 4 captured
-- bytes are usually the middle of a message, not a length field.  After the
-- first cut segment in a direction, message boundaries in that direction are
-- unknown, so a later fully captured segment is decoded only if it is exactly
-- a chain of well-formed messages; otherwise it is shown as continuation data.
-- first_cut[direction] = number of the first cut frame in that direction.  The
-- capture is dissected in order first, so the table is complete before any
-- random-access re-dissection and the per-frame decision never changes.
local first_cut = {}

function p2pcn.init()
    first_cut = {}
    info_frame, info_text = nil, nil
end

local function direction(pinfo)
    return string.format("%s:%d>%s:%d", tostring(pinfo.src), pinfo.src_port,
                         tostring(pinfo.dst), pinfo.dst_port)
end

-- True if tvb is a whole number of well-formed messages and nothing else.
local function exact_chain(tvb)
    local off, total = 0, tvb:len()
    while off < total do
        if total - off < HEADER_LEN then return false end
        local length = tvb(off, HEADER_LEN):uint()
        if length > MAX_FRAME_LEN or off + HEADER_LEN + length > total then return false end
        if length > 0 then
            local mtype, payload = tvb(off + HEADER_LEN, 1):uint(), length - 1
            if mtype == 0 then
                if payload ~= HANDSHAKE_PAYLOAD then return false end
            elseif mtype == 2 or mtype == 4 then
                if payload ~= 4 then return false end
            elseif mtype == 3 then
                if payload < 4 then return false end
            elseif mtype ~= 1 then
                return false
            end
        end
        off = off + HEADER_LEN + length
    end
    return total > 0
end

local function note(tree, tvb, text)
    local item = tree:add(p2pcn, tvb())
    item:append_text(" " .. text)
    item:add(f.truncated, tvb(), true):set_generated()
    return tvb:len()
end

function p2pcn.dissector(tvb, pinfo, tree)
    local captured, reported = tvb:len(), tvb:reported_len()
    local dir = direction(pinfo)
    if captured < reported then
        if first_cut[dir] == nil or pinfo.number < first_cut[dir] then
            first_cut[dir] = pinfo.number
        end
        return note(tree, tvb, string.format("[truncated capture: %d of %d bytes]",
                                             captured, reported))
    end
    if first_cut[dir] ~= nil and pinfo.number > first_cut[dir] and not exact_chain(tvb) then
        return note(tree, tvb, string.format("[continuation data, %d bytes: message boundaries "
                                             .. "unknown after truncated frame %d]",
                                             captured, first_cut[dir]))
    end
    return dissect_tcp_pdus(tvb, tree, HEADER_LEN, get_pdu_len, dissect_pdu, true)
end

DissectorTable.get("tcp.port"):add(PORT, p2pcn)
