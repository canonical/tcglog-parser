// Copyright 2026 Canonical Ltd.
// Licensed under the LGPLv3 with static-linking exception.
// See LICENCE file for details.

package tcglog_test

import (
	"bytes"
	"crypto"
	"os"

	"github.com/canonical/go-tpm2"

	. "gopkg.in/check.v1"

	. "github.com/canonical/tcglog-parser"
)

type malformedSuite struct{}

var _ = Suite(&malformedSuite{})

// bootGuardEventDataHex is the data of an EV_EFI_VARIABLE_DRIVER_CONFIG event
// that the firmware of a Dell Precision 5820 Tower (BIOS 2.53.0) measures to
// PCR 7. It is the NULL terminated UTF-16LE string "Boot Guard Measured S-CRTM"
// and not a UEFI_VARIABLE_DATA structure. If it is decoded as one,
// UnicodeNameLength is 0x004d002000640072.
const bootGuardEventDataHex = "42006f006f007400200047007500610072006400" + // "Boot Guard"
	"20004d0065006100730075007200650064002000" + // " Measured "
	"53002d004300520054004d000000" // "S-CRTM\0"

func (s *malformedSuite) TestDecodeEventDataEFIVariableBootGuardString(c *C) {
	data := decodeHexString(c, bootGuardEventDataHex)
	c.Assert(data, HasLen, 54)

	_, err := DecodeEventDataEFIVariable(data)
	c.Check(err, ErrorMatches, `UnicodeNameLength \(21673710652227698\) exceeds the remaining event data size \(22 bytes\)`)
}

func (s *malformedSuite) TestDecodeEventDataEFIVariableDataTooLong(c *C) {
	// Valid "SecureBoot" variable, but VariableDataLength is 2^64-1.
	data := decodeHexString(c, "61dfe48bca93d211aa0d00e098032b8c0a00000000000000ffffffffffffffff53006500630075007200650042006f006f00740001")
	_, err := DecodeEventDataEFIVariable(data)
	c.Check(err, ErrorMatches, `VariableDataLength \(18446744073709551615\) exceeds the remaining event data size \(1 bytes\)`)
}

func (s *malformedSuite) TestDecodeEventDataEFIVariableNameLengthOverflow(c *C) {
	// UnicodeNameLength * 2 would overflow uint64.
	data := decodeHexString(c, "61dfe48bca93d211aa0d00e098032b8c0100000000000080000000000000000000")
	_, err := DecodeEventDataEFIVariable(data)
	c.Check(err, ErrorMatches, `UnicodeNameLength \(9223372036854775809\) exceeds .*`)
}

func (s *malformedSuite) TestDecodeEventDataEFIHandoffTablePointersHugeCount(c *C) {
	data := decodeHexString(c, "ffffffffffffffff")
	_, err := DecodeEventDataEFIHandoffTablePointers(data)
	c.Check(err, ErrorMatches, `NumberOfTables \(18446744073709551615\) exceeds the remaining event data size \(0 bytes\)`)
}

func (s *malformedSuite) TestDecodeEventDataEFIHandoffTablePointers2HugeCount(c *C) {
	data := decodeHexString(c, "0441424344"+"ffffffffffffffff")
	_, err := DecodeEventDataEFIHandoffTablePointers2(data)
	c.Check(err, ErrorMatches, `NumberOfTables \(18446744073709551615\) exceeds the remaining event data size \(0 bytes\)`)
}

func (s *malformedSuite) TestDecodeEventDataTaggedEventDataTooLong(c *C) {
	data := decodeHexString(c, "01000000"+"05000000"+"00010203")
	_, err := DecodeEventDataTaggedEvent(data)
	c.Check(err, ErrorMatches, `cannot read taggedEventData: unexpected EOF`)
}

// TestReadLogWithMalformedEFIVariableEvent checks that a log containing the
// malformed event is read in full, with the bad event marked as invalid and
// its raw bytes preserved.
func (s *malformedSuite) TestReadLogWithMalformedEFIVariableEvent(c *C) {
	f, err := os.Open("testdata/binary_bios_measurements")
	c.Assert(err, IsNil)
	defer f.Close()
	log, err := ReadLog(f, &LogOptions{})
	c.Assert(err, IsNil)

	data := decodeHexString(c, bootGuardEventDataHex)
	digests := make(DigestMap)
	for _, alg := range log.Algorithms {
		digests[alg] = ComputeEventDigest(alg.GetHash(), data)
	}
	n := len(log.Events)
	// Insert it before the SecureBoot variable measurement, as the affected
	// firmware does.
	ev := &Event{PCRIndex: 7, EventType: EventTypeEFIVariableDriverConfig, Digests: digests, Data: OpaqueEventData(data)}
	log.Events = append([]*Event{log.Events[0], ev}, log.Events[1:]...)

	w := new(bytes.Buffer)
	c.Assert(log.Write(w), IsNil)

	log2, err := ReadLog(bytes.NewReader(w.Bytes()), &LogOptions{})
	c.Assert(err, IsNil)
	c.Check(log2.Events, HasLen, n+1)

	bad := log2.Events[1]
	c.Check(bad.PCRIndex, Equals, tpm2.Handle(7))
	c.Check(bad.EventType, Equals, EventTypeEFIVariableDriverConfig)
	err, isErr := bad.Data.(error)
	c.Assert(isErr, Equals, true)
	c.Check(err, ErrorMatches, `UnicodeNameLength .* exceeds the remaining event data size \(22 bytes\)`)
	raw, err := bad.Data.Bytes()
	c.Check(err, IsNil)
	c.Check(raw, DeepEquals, data)
	c.Check(bad.Digests[tpm2.HashAlgorithmSHA256], DeepEquals, tpm2.Digest(ComputeEventDigest(crypto.SHA256, data)))

	// The other events are unaffected.
	for i, ev := range log2.Events {
		if i == 1 {
			continue
		}
		c.Check(ev, DeepEquals, log.Events[i], Commentf("event %d", i))
	}
}
