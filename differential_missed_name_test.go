package erofs_test

import (
	"bytes"
	"errors"
	"slices"
	"testing"

	"github.com/forkcloser/go-erofs"
)

// TestDifferentialJudgesAMissedNameByWhatItLeadsTo: in a directory block out
// of name order the reference's search and the reader's do not find the
// same names, and a metadata-only copy takes every name from the listing.
// What a name leads to is read by whoever finds it, and the differential
// holds a refusal of it against what the reference makes of it when it
// reads it too, and takes the reference's own refusal of it as no verdict
// on the image. Each image here is small-chunk-512 with byte edits; before,
// each was "a sound image refused" or "a truncated image served". d's
// dirents start at 1280 and its names at 1376; d/sub's second block starts
// at 2112, its names at 2220.
func TestDifferentialJudgesAMissedNameByWhatItLeadsTo(t *testing.T) {
	t.Parallel()

	im := committed(t, "small-chunk-512")

	notImplemented := func(v verdict) bool { return v.notImplemented }
	truncated := func(v verdict) bool { return len(v.searched) == 1 && v.searched[0] == "truncated" }

	for _, tc := range []struct {
		name  string
		edits [][2]int
		// reader is the class of the reader's verdict, and held what the
		// reference made of the missed name for that verdict to stand.
		reader string
		held   func(verdict) bool
		// refused: the metadata-only copy is refused as not implemented.
		refused bool
	}{
		{
			"a 48-bit chunk map under a name no search finds, the fuzzer's",
			[][2]int{{2220, 0x05}, {1968, 0x58}},
			"ok", notImplemented, true,
		},
		{
			"a 48-bit chunk map under a name the reader finds",
			[][2]int{{2220, 0x05}, {5168, 0x58}},
			"unsupported", notImplemented, true,
		},
		{
			"a map past the image under a name the reader finds",
			[][2]int{{2220, 0x05}, {5161, 0xff}},
			"corrupt", truncated, false,
		},
		{
			"a map past the image under a name only the reference finds",
			[][2]int{{2234, 0x05}, {5161, 0x58}},
			"ok", truncated, false,
		},
		{
			// d/c is given d/sub's nid and a directory's type, and d/h c's
			// name: the reference finds the directory and the reader the
			// file. d/sub's own name is one no search finds.
			"a map past the image below a directory only the reference finds",
			[][2]int{{1032, 0x06}, {1304, 64}, {1314, 2}, {1381, 'c'}, {1383, 't'}, {5161, 0x58}},
			"ok", func(v verdict) bool { return slices.Contains(v.searched, "truncated") }, false,
		},
		{
			// 1032 takes the superblock's checksum off, whose block d's names are in.
			"a 48-bit chunk map below a directory no search finds",
			[][2]int{{1032, 0x06}, {1383, 't'}, {1968, 0x58}},
			"ok", notImplemented, true,
		},
		{
			// The name's dirent is given d/sub's nid and a directory's type.
			"a name that leads to the directory it is in",
			[][2]int{{2220, 0x05}, {2112, 64}, {2122, 2}},
			"ok", func(verdict) bool { return true }, false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			img := bytes.Clone(im.Img)
			for _, e := range tc.edits {
				img[e[0]] = byte(e[1])
			}

			ref, got := referenceVerdict(img, im.Blob), readerVerdict(img, im.Blob)
			if ref.class != "ok" || !ref.unsortedDir || !tc.held(ref) {
				t.Fatalf("the reference: %s (%v), out of order %v, not implemented %v, searched %v",
					ref.class, ref.err, ref.unsortedDir, ref.notImplemented, ref.searched)
			}

			if got.class != tc.reader {
				t.Fatalf("the reader: %s (%v); want %s", got.class, got.err, tc.reader)
			}

			if d := judge(ref, got); d != "" {
				t.Errorf("the reader: %s (%v)", d, got.err)
			}

			fsys, err := erofs.Open(bytes.NewReader(img))
			if err != nil {
				t.Fatal(err)
			}

			_, cerr := copyOpened(fsys, true, img, im.Extra())
			if errors.Is(cerr, erofs.ErrNotImplemented) != tc.refused {
				t.Errorf("the metadata-only copy: %v; refused as not implemented is %v", cerr, tc.refused)
			}

			if checkEditedCopy(t, im, img, tc.name) != 1 {
				t.Error("the copies were not judged")
			}
		})
	}

	// What it does not hold: a refusal the reference does not share when
	// it reads what the name leads to.
	for _, tc := range []struct {
		searched []string
		got      string
		held     bool
	}{
		{nil, "corrupt", false},
		{[]string{"truncated"}, "corrupt", true},
		{[]string{"truncated"}, "eof", false},
		{[]string{"unsupported"}, "unsupported", true},
		{[]string{"unsupported"}, "invalid", false},
		{[]string{"unsupported", "truncated"}, "eof", false},
	} {
		ref := verdict{class: "ok", complete: true, searched: tc.searched}
		if d := judge(ref, verdict{class: tc.got}); (d == "") != tc.held {
			t.Errorf("searched %v, the reader %s: %q; held is %v", tc.searched, tc.got, d, tc.held)
		}
	}
}
