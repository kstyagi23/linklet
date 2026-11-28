# ADR-006: Aggregate Route Ownership

Status: accepted for IPv4 desktop MVP; native acceptance required.

Connect has one device source /32 and one aggregate WireGuard interface. Each destination belongs to exactly one gateway peer. Same-gateway profiles merge/deduplicate. Cross-gateway exact/overlapping routes, gateway/source-address collisions, and currently connected local-subnet overlap reject the whole candidate. Initial adapters reject DNS, IPv6, and defaults until explicitly supported and tested.

One Node can host several server interfaces with the same device source authorized independently. Its main routing table cannot distinguish which interface owns return packets to that source. Node therefore needs explicitly owned per-VPN return-routing tables and connection marks, restored before return routing. This server-side isolation is not automatic client route-priority conflict resolution.

Mappings must be stable across gateway addition/removal and worker restart. Reserved tables, mark masks, and rule priorities must be documented and checked for foreign collisions before mutation. Never reassign a live connection's mark to a different VPN or flush unrelated routing rules. Removing an interface cleans only its recorded owned objects. Ingress source mapping and both-direction ACL/lease checks remain mandatory; a routing mark is not authorization.

Consequences: this is a deliberate limited use of server policy routing to support multiple owned VPN interfaces. Overlapping client destination ownership is still rejected, and namespaces/VRFs/translation/HA failover remain deferred. If a host's existing mark/rule ownership cannot be proven compatible, Node fails closed rather than guessing.
