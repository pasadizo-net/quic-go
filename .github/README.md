<p align="center">
  <img src="https://raw.githubusercontent.com/pasadizo-net/.github/main/assets/banner.png" alt="Pasadizo, a secret passage for your whole network" width="100%">
</p>

<p align="center">
  <a href="https://github.com/pasadizo-net/quic-go/actions/workflows/pasadizo-ci.yml"><img alt="CI" src="https://img.shields.io/github/actions/workflow/status/pasadizo-net/quic-go/pasadizo-ci.yml?branch=main&label=ci"></a>
  <a href="https://github.com/pasadizo-net/quic-go/actions/workflows/pasadizo-sync.yml"><img alt="Upstream sync" src="https://img.shields.io/github/actions/workflow/status/pasadizo-net/quic-go/pasadizo-sync.yml?branch=main&label=upstream%20sync"></a>
  <a href="../LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-1E1B4B"></a>
  <a href="https://github.com/SagerNet/quic-go"><img alt="Based on sagernet/quic-go" src="https://img.shields.io/badge/based%20on-sagernet%2Fquic--go-64748B"></a>
</p>

# quic-go for Pasadizo

This repository is [sagernet/quic-go](https://github.com/SagerNet/quic-go), the fork of [quic-go](https://github.com/quic-go/quic-go) that sing-box and sing-quic use, with the changes that [Pasadizo](https://github.com/pasadizo-net/pasadizo) needs in it. It is upstream's history of the `dev` branch, and each change is one commit on top of it.

**This repository is not affiliated with quic-go, sagernet/quic-go, sing-box or their authors**, and it is not endorsed by them. Report problems with this build here, never upstream.

## The changes

| Change | Files |
| --- | --- |
| The multipath extension of QUIC, [RFC 10069](https://www.rfc-editor.org/rfc/rfc10069): one connection sends and receives on several network paths at once, and moves the packets of a path that stops working to the others without a new handshake. See [Multipath](#multipath-rfc-10069) below. | `multipath.go`, `multipath_conn.go`, `packet_packer_multipath.go`, `internal/wire/multipath_frames.go`, `internal/handshake/multipath_aead.go`, `internal/ackhandler/sent_packet_handler_multipath.go`, and hooks in `connection.go`, `packet_unpacker.go`, `conn_id_generator.go`, `client.go`, `config.go`, `interface.go`, `internal/wire/ack_frame.go`, `internal/wire/frame_parser.go`, `internal/wire/transport_parameters.go`, `internal/handshake/updatable_aead.go`, `qlog/` |

Changes go into new files where that is possible, so that a merge of upstream seldom conflicts.

## Multipath (RFC 10069)

`Config.EnableMultipath` announces the extension (`initial_max_path_id`, `Config.MaxPathID`, 7 by default) on both endpoints. Once both announced it, the client opens a path with `Conn.OpenPath` (on a `Transport`) or `Conn.OpenPathConn` (on a connected UDP socket, for example one bound to another interface), and both endpoints send on all paths. `MultipathPath.SetBackup` and `Close` change and close a path, `Conn.PathStats` reports each path, and `Conn.SetPathCongestionControl` or `PathOptions.CongestionControl` give each path its own congestion controller. Both endpoints must be this library: it is tested against itself only.

What is implemented:

- the `initial_max_path_id` transport parameter (0x3e), which is not remembered for 0-RTT, and the refusal of zero-length connection IDs: a connection that announces multipath uses connection IDs even on a single-use `Transport`;
- the nonce of Section 2.4, the path ID XORed into the first 32 bits of the IV, for every 1-RTT packet (path 0 is unchanged), with the example of the RFC as a test;
- a packet number space, `PATH_ACK` acknowledgments, loss detection, RTT estimate and congestion controller per path. Acknowledgments of a path are sent on that path, path 0 included once a second path is used;
- path IDs, `PATH_NEW_CONNECTION_ID` and `PATH_RETIRE_CONNECTION_ID` for every path (path 0 keeps `NEW_CONNECTION_ID` too), `MAX_PATH_ID` to replace the IDs of closed paths, which are never reused, and `PATHS_BLOCKED`;
- opening a path by the client with a `PATH_CHALLENGE` padded to the packet size, answered with `PATH_RESPONSE` on the same path; the server validates the client's address with a challenge of its own before it sends data, and follows a NAT rebinding of a path;
- `PATH_ABANDON` in both directions: the path's packets in flight are sent on the other paths, its state is kept for 3 PTOs and its connection IDs are then retired;
- `PATH_STATUS_AVAILABLE` and `PATH_STATUS_BACKUP`: no endpoint sends on a backup path while an available path works;
- the reaction to a probe timeout of Section 5.7: a path that stops acknowledging while another path works is marked failed, its packets in flight go out again on the other paths at once, and it gets a PING about once a second until it acknowledges again. A scheduler that fills the path with the lowest RTT first and uses the others when it is limited by congestion control or pacing, so the paths are aggregated; a PING on an idle path every `KeepAlivePeriod`;
- key updates across paths: the key phase is shared, a packet of another path with the other key phase is tried with the previous keys first, and key updates are only initiated on acknowledgments of path 0;
- the CONNECTION_CLOSE is sent on every path.

What is not:

- `PATH_CIDS_BLOCKED` is checked when received but never sent, and only one connection ID is issued per path besides path 0; stateless reset tokens of paths other than path 0 are not used to detect a stateless reset;
- `PATH_ACK` frames are not sent for packets that arrive on an abandoned path, so the peer counts them as lost when it deletes the path;
- path MTU discovery is off on a multipath connection, and every path uses the initial packet size (the simple option of Section 5.8);
- ECN is only used on path 0; there is no coupled congestion control (Section 5.3), each path's controller is independent;
- the server never abandons a path on its own, and connection migration (`Conn.AddPath`) and the FIPS 140 mode of the standard library's AES-GCM, which cannot put the path ID into the nonce, are not available on a multipath connection.

## How Pasadizo uses it

The module path is still `github.com/sagernet/quic-go`, so no import changes anywhere. Pasadizo's `go.mod` takes this repository with a `replace`:

```
replace github.com/sagernet/quic-go => github.com/pasadizo-net/quic-go <version of a commit of main>
```

Pasadizo's `require` line keeps the version that sing-box pins. That commit must be an ancestor of the commit the `replace` names: otherwise Pasadizo would build with older QUIC code than sing-box asks for.

There are no releases and no tags of this repository's own: a Go pseudo-version of a commit of `main` is enough for the `replace`.

## Staying in sync with upstream

`.github/workflows/pasadizo-sync.yml` runs every Monday, before Pasadizo's own sync. When upstream's `dev` has new commits, it merges them into a branch `sync/<commit>`, vets, builds and tests the merge, and opens a pull request against `main`; on a merge conflict it opens an issue. Nothing reaches `main` without a person merging the pull request.

The job that runs upstream's code has a read-only token. A second job, which runs no code from the repository, repeats the merge and opens the pull request.

Upstream removes quic-go's tests from its fork (`remove-unused.sh`), so the only tests here are the ones that come with Pasadizo's changes.

## License

MIT, as upstream. See [LICENSE](../LICENSE).
