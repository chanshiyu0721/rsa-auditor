package benchmark
import "crypto/tls"

// Public TLS edge. The only selected group is standard hybrid TLS.
var negotiated = tls.Config{CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}}
