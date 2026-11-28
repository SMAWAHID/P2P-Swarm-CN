# Annotated Wireshark screenshots

These are real Wireshark 4.6.9 GUI screenshots of the three captures in `pcaps/`. The P2PCN peer protocol is decoded by our Lua dissector (`evidence/p2pcn.lua`). Each figure has a title, numbered red boxes on the screenshot, and a numbered explanation for each box underneath.

| Figure | Capture | What it shows |
|---|---|---|
| [01_announce_request.png](01_announce_request.png) | `announce.pcapng`, frame 4 | The seed's `GET /announce?info_hash=…&peer_id=…&port=6881` to the tracker on TCP 8000 |
| [02_announce_response.png](02_announce_response.png) | `announce.pcapng`, frame 8 | The tracker's `200 OK` JSON reply: `{"complete":1, "incomplete":0, "interval":10, "peers":[]}` |
| [03_handshake_bitfield.png](03_handshake_bitfield.png) | `peerwire.pcapng`, frame 7 | HANDSHAKE (length 59, tag `P2PCN1`, info_hash, peer_id) and BITFIELD in both directions; the seed's BITFIELD has all 200 bits set |
| [04_request_piece_have.png](04_request_piece_have.png) | `peerwire.pcapng`, frame 245 | REQUEST → PIECE (262,144 bytes) → HAVE for piece 69; p1 then serves the piece to its neighbours |
| [05_transit_retransmissions.png](05_transit_retransmissions.png) | `transit_loss5.pcapng`, frame 80 | TCP retransmissions on the transit link at 5 % netem loss; every one involves LAN C |

To reproduce a figure, open the capture with the dissector and the same display filter:

```console
wireshark -X lua_script:evidence/p2pcn.lua -r pcaps/peerwire.pcapng -Y "p2pcn.type == 0 || p2pcn.type == 1" -g 7
```

The figures in the parent folder (`docs/screenshots/`) show the same frames rendered from tshark output, with the full dissector tree expanded.

Two notes on the counts:

- Wireshark 4.6.9 marks 1,058 packets in `transit_loss5.pcapng` as retransmissions.
- `pcaps/transit_loss5.txt` was made with tshark 4.2.2 and counts 1,504.

The difference is how the two versions classify out-of-order repairs.
