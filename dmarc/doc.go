// Package dmarc reads DMARC aggregate reports, the XML documents that mailbox
// providers send to the rua address of a domain (RFC 7489 appendix C, and the
// later schema that adds np, testing, discovery_method and generator).
//
// ParseMessage finds the report in an e-mail and Parse reads it from bytes. The
// report is XML, gzip or a zip with one file, told apart by its first bytes and
// decompressed in memory. Reports come from anyone who can send mail, so the
// reader is bounded: a limit on the decompressed bytes that is counted while
// they are read, a limit on the records, one file per archive, no archive
// inside an archive, and no document type declaration, so no entity is ever
// expanded.
//
// A domain found in a report is a claim of whoever sent it. The caller decides
// whether the report is about a domain it knows.
//
// The package depends on the standard library and on arandu-mail/mime.
package dmarc
