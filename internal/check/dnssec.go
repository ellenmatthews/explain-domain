package check

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"

	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/net/publicsuffix"

	"github.com/ellenmatthews/explain-domain/internal/explain"
	"github.com/ellenmatthews/explain-domain/internal/lookup"
	"github.com/ellenmatthews/explain-domain/internal/target"
)

// DNSSEC checks whether the domain's parent zone publishes a DS record.
type DNSSEC struct {
	dns lookup.DNS
}

// NewDNSSEC returns the DNSSEC check.
func NewDNSSEC(dns lookup.DNS) *DNSSEC {
	return &DNSSEC{dns: dns}
}

// ID implements Check.
func (c *DNSSEC) ID() string { return "dnssec" }

// DNSSECData is the DNSSEC check's machine-readable result.
type DNSSECData struct {
	Zone   string     `json:"zone"`
	Signed bool       `json:"signed"`
	DS     []DSRecord `json:"ds,omitempty"`
}

// DSRecord is one decoded DS record (RFC 4034 section 5.1).
type DSRecord struct {
	KeyTag     uint16 `json:"key_tag"`     // identifies which of the zone's keys this points to
	Algorithm  uint8  `json:"algorithm"`   // signing algorithm of that key
	DigestType uint8  `json:"digest_type"` // hash used to fingerprint the key
	Digest     string `json:"digest"`
}

// Algorithm and digest numbers from the IANA DNSSEC registries.
var (
	dnssecAlgorithms = map[uint8]string{
		5: "RSA/SHA-1", 7: "RSA/SHA-1", 8: "RSA/SHA-256", 10: "RSA/SHA-512",
		13: "ECDSA P-256", 14: "ECDSA P-384", 15: "Ed25519", 16: "Ed448",
	}
	dsDigestTypes = map[uint8]string{1: "SHA-1", 2: "SHA-256", 4: "SHA-384"}
)

// Run implements Check. DS records exist at the point where a domain is delegated, so for www.example.com this checks example.com.
func (c *DNSSEC) Run(ctx context.Context, d target.Domain) Result {
	zone, err := publicsuffix.EffectiveTLDPlusOne(string(d))
	if err != nil {
		zone = string(d)
	}
	r := Result{Commands: []string{fmt.Sprintf("dig DS %s +short", zone)}}

	resp, err := c.dns.Lookup(ctx, zone, lookup.TypeDS)
	if err != nil {
		r.Status, r.Err = StatusError, err.Error()
		return r
	}
	if resp.RCode == dnsmessage.RCodeNameError {
		r.Status, r.Err = StatusError, fmt.Sprintf("%s: %s", zone, explain.NoDomain)
		return r
	}

	data := DNSSECData{Zone: zone}
	weak := false
	for _, a := range resp.Answers {
		if a.Type != lookup.TypeDS || a.Name != zone {
			continue
		}
		ds, err := parseDS(a.Value)
		if err != nil {
			continue
		}
		data.DS = append(data.DS, ds)
		weak = weak || ds.DigestType == 1
		r.Values = append(r.Values, Field{"DS", fmt.Sprintf("key %d, %s, %s digest",
			ds.KeyTag, nameOr(dnssecAlgorithms, ds.Algorithm), nameOr(dsDigestTypes, ds.DigestType))})
	}
	data.Signed = len(data.DS) > 0
	r.Status, r.Data = StatusOK, data
	if data.Signed {
		for _, f := range r.Values {
			r.Brief = append(r.Brief, "signed\t"+f.Value)
		}
	} else {
		r.Brief = []string{"not signed"}
	}

	parent := zone[strings.Index(zone, ".")+1:]
	if data.Signed {
		r.Findings = append(r.Findings, Finding{explain.DNSSECSigned(zone, parent), Authenticity})
	} else {
		r.Findings = append(r.Findings, Finding{explain.DNSSECUnsigned(zone), Authenticity})
	}
	if weak {
		r.Findings = append(r.Findings, Finding{explain.DNSSECWeakDigest, Integrity})
	}
	return r
}

// parseDS decodes DS record data: a 2-byte key tag, 1-byte algorithm, 1-byte digest type, then the digest itself.
func parseDS(hexData string) (DSRecord, error) {
	b, err := hex.DecodeString(hexData)
	if err != nil {
		return DSRecord{}, err
	}
	if len(b) < 5 {
		return DSRecord{}, fmt.Errorf("DS record too short: %d bytes", len(b))
	}
	return DSRecord{
		KeyTag:     binary.BigEndian.Uint16(b[0:2]),
		Algorithm:  b[2],
		DigestType: b[3],
		Digest:     strings.ToUpper(hex.EncodeToString(b[4:])),
	}, nil
}

func nameOr(names map[uint8]string, n uint8) string {
	if name, ok := names[n]; ok {
		return name
	}
	return fmt.Sprintf("type %d", n)
}
