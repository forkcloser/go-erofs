package erofs_test

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"github.com/forkcloser/go-erofs"
	"github.com/forkcloser/go-erofs/internal/corpus"
	"github.com/forkcloser/go-erofs/internal/erofsspec"
)

// attributedImage is an image of empty files "f00000".. in its root, each
// with the attributes attrs gives its number.
func attributedImage(t *testing.T, files int, attrs func(i int) map[string]string) []byte {
	t.Helper()

	out := &testBuffer{}
	w := erofs.Create(out, erofs.WithBuildTime(corpus.BuildTime, 0))

	for i := range files {
		name := fmt.Sprintf("/f%05d", i)
		writeFile(t, w, name, nil)

		for attr, value := range attrs(i) {
			if err := w.Setxattr(name, attr, value); err != nil {
				t.Fatal(err)
			}
		}
	}

	if err := w.Close(); err != nil {
		t.Fatal(err)
	}

	return out.Bytes()
}

// copyRoutes are the two ways a copy reads an image: the walk, which a copy
// with its data takes, and the image's own metadata, which a metadata-only
// copy takes.
func copyRoutes() map[string][]erofs.CopyOpt {
	return map[string][]erofs.CopyOpt{
		"with its data": nil,
		"metadata-only": {erofs.MetadataOnly()},
	}
}

// leftBy is the bytes still allocated, once what nothing refers to is
// collected, of what the package allocated while do ran, and what do
// answered, which is not collected before they are read. The process's live
// heap does not tell it: the runtime allocates there too, for each goroutine
// it parks, the collector's own among them. A budget leaves room for what
// the runtime allocates under the package's own calls: the table of a type
// switch or assertion, of tens of bytes, built one miss in a thousand. What
// the package allocated before do and let go of while it ran is taken off
// only where the profile had it, one block in many at the rate a process
// starts with: the reading can be lower for it, never higher.
func leftBy[T any](do func() T) (int64, T) {
	// The rate is the process's, and only at this one is every allocation in
	// the profile: a test that measures runs beside no other.
	rate := runtime.MemProfileRate
	runtime.MemProfileRate = 1 //nolint:reassign // the rate is set by assigning it

	defer func() { runtime.MemProfileRate = rate }() //nolint:reassign // the rate is set by assigning it

	before := inUseOfPackage()

	answer := do()

	return inUseOfPackage() - before, answer
}

// holding is a Writer on out that fill has filled, and the bytes it holds
// of what the package allocated while it was made and filled.
func holding(t *testing.T, out io.WriteSeeker, fill func(w *erofs.Writer) error) (*erofs.Writer, int64) {
	t.Helper()

	type filled struct {
		w   *erofs.Writer
		err error
	}

	held, made := leftBy(func() filled {
		w := erofs.Create(out)

		return filled{w: w, err: fill(w)}
	})
	if made.err != nil {
		t.Fatal(made.err)
	}

	return made.w, held
}

// inUseOfPackage is the bytes in use that the memory profile has under a
// function of the package.
func inUseOfPackage() int64 {
	// Twice: what a sync.Pool was given back outlives one collection.
	for range 2 {
		//revive:disable-next-line:call-to-gc // the profile is of what a collection left
		runtime.GC()
	}

	records := []runtime.MemProfileRecord{}

	// The profile is asked for again while it has more records than there
	// is room for: making the room is an allocation, and may add one.
	n, ok := runtime.MemProfile(nil, false)
	for !ok {
		records = make([]runtime.MemProfileRecord, 2*n)
		n, ok = runtime.MemProfile(records, false)
	}

	own := reflect.TypeFor[erofs.Writer]().PkgPath() + "."

	var inUse int64

	for i := range records[:n] {
		if under(records[i].Stack(), own) {
			inUse += records[i].InUseBytes()
		}
	}

	return inUse
}

// under says a stack has a function whose name starts with prefix.
func under(stack []uintptr, prefix string) bool {
	frames := runtime.CallersFrames(stack)

	for {
		frame, more := frames.Next()
		if strings.HasPrefix(frame.Function, prefix) {
			return true
		}

		if !more {
			return false
		}
	}
}

// heldByCopy is what a Writer holds once it has copied img, until Close.
func heldByCopy(t *testing.T, img []byte, opts ...erofs.CopyOpt) int64 {
	t.Helper()

	src := openWithDevices(t, img)

	w, held := holding(t, &testBuffer{}, func(w *erofs.Writer) error { return w.CopyFrom(src, opts...) })

	if err := w.Close(); err != nil {
		t.Fatal(err)
	}

	return held
}

// TestContractCopyHoldsOnceTheAttributesItsFilesShare: a copy of a tree
// whose files all carry the same attributes, as the files of a labelled tree
// do, holds them once and not once a file. Twenty thousand files with a
// label of 216 bytes cost the copy under sixteen bytes a file more than the
// same files without one.
//
//nolint:paralleltest // measures what the package allocated; a parallel test's would count in it
func TestContractCopyHoldsOnceTheAttributesItsFilesShare(t *testing.T) {
	const files = 20000

	label := map[string]string{
		"security.selinux": strings.Repeat("system_u:object_r:usr_t:s0 ", 8),
		"user.origin":      "the same on every file",
	}

	plain := attributedImage(t, files, func(int) map[string]string { return nil })
	labelled := attributedImage(t, files, func(int) map[string]string { return label })

	for route, opts := range copyRoutes() {
		t.Run(route, func(t *testing.T) {
			extra := heldByCopy(t, labelled, opts...) - heldByCopy(t, plain, opts...)
			if extra > files*16 {
				t.Errorf("the attributes cost the copy %d bytes, %d a file; want them held once, under 16 a file",
					extra, extra/files)
			}
		})
	}
}

// TestContractSetxattrOnOneOfTheFilesACopyGaveTheSameAttributes: files a
// copy found with the same attributes are apart afterwards: one set on a
// file, a new name or a new value, is on that file and on no other.
func TestContractSetxattrOnOneOfTheFilesACopyGaveTheSameAttributes(t *testing.T) {
	t.Parallel()

	img := attributedImage(t, 3, func(int) map[string]string {
		return map[string]string{"user.k": "v", "user.kept": "kept"}
	})

	for route, opts := range copyRoutes() {
		t.Run(route, func(t *testing.T) {
			t.Parallel()

			src := openWithDevices(t, img)

			out := &testBuffer{}
			w := erofs.Create(out, erofs.WithBuildTime(corpus.BuildTime, 0))

			if err := errors.Join(
				w.CopyFrom(src, opts...),
				w.Setxattr("/f00000", "user.k", "changed"),
				// One name that sorts before the copy's, one after.
				w.Setxattr("/f00001", "user.a", "first"),
				w.Setxattr("/f00001", "user.z", "last"),
			); err != nil {
				t.Fatal(err)
			}

			want := map[string]map[string]string{
				"f00000": {"user.k": "changed", "user.kept": "kept"},
				"f00001": {"user.a": "first", "user.k": "v", "user.kept": "kept", "user.z": "last"},
				"f00002": {"user.k": "v", "user.kept": "kept"},
			}

			// Before Close, as Stat reads an entry back.
			for name, attrs := range want {
				info, err := w.Stat(name)
				if err != nil {
					t.Fatal(err)
				}

				if st, ok := info.Sys().(*erofs.Stat); !ok || !maps.Equal(st.Xattrs, attrs) {
					t.Errorf("Stat(%s) before Close: Sys() is %v; want the attributes %v", name, info.Sys(), attrs)
				}

				by, ok := info.(interface {
					GetAllXattr() map[string]string
					GetXattr(name string) (string, bool)
				})
				if !ok {
					t.Fatalf("Stat(%s) before Close lacks the xattr accessors", name)
				}

				if all := by.GetAllXattr(); !maps.Equal(all, attrs) {
					t.Errorf("Stat(%s) before Close: GetAllXattr is %v; want %v", name, all, attrs)
				}

				for attr, value := range attrs {
					if got, has := by.GetXattr(attr); !has || got != value {
						t.Errorf("Stat(%s) before Close: GetXattr(%s) is %q, %v; want %q", name, attr, got, has, value)
					}
				}

				if got, has := by.GetXattr("user.none"); has {
					t.Errorf("Stat(%s) before Close: GetXattr of a name it lacks is %q", name, got)
				}
			}

			if err := w.Close(); err != nil {
				t.Fatal(err)
			}

			ref, err := erofsspec.Parse(out.Bytes())
			if err != nil {
				t.Fatal(err)
			}

			for name, attrs := range want {
				in, err := ref.Resolve(name, 0)
				if err != nil {
					t.Fatal(err)
				}

				if got := xattrsOf(in); !maps.Equal(got, attrs) {
					t.Errorf("%s has %v in the image; want %v", name, got, attrs)
				}
			}
		})
	}
}

// TestContractCopyWritesAttributesInTheOrderOfTheirNames: the attributes of
// a file are in the image in the order of their names, whatever order its
// source had them in: a map has none, and the image of a tree is the same
// bytes each time it is written.
func TestContractCopyWritesAttributesInTheOrderOfTheirNames(t *testing.T) {
	t.Parallel()

	attrs := map[string]string{}
	for _, name := range []string{"user.e", "trusted.b", "user.a", "security.d", "user.c", "trusted.f"} {
		attrs[name] = "the value of " + name
	}

	// The format's name indexes: user 1, trusted 4, security 6.
	unordered := corpus.Assemble(corpus.Layout{BlockBits: 12, Entries: []corpus.AEntry{{
		Name: "f00000", Mode: 0o100644, Nlink: 1,
		Inline: []corpus.AXattr{
			{Index: 1, Suffix: "e", Value: []byte("the value of user.e")},
			{Index: 4, Suffix: "b", Value: []byte("the value of trusted.b")},
			{Index: 1, Suffix: "a", Value: []byte("the value of user.a")},
			{Index: 6, Suffix: "d", Value: []byte("the value of security.d")},
			{Index: 1, Suffix: "c", Value: []byte("the value of user.c")},
			{Index: 4, Suffix: "f", Value: []byte("the value of trusted.f")},
		},
	}}})

	for source, img := range map[string][]byte{
		"an image in their order":   attributedImage(t, 1, func(int) map[string]string { return attrs }),
		"an image in another order": unordered,
	} {
		for route, opts := range copyRoutes() {
			t.Run(source+", "+route, func(t *testing.T) {
				t.Parallel()

				src := openWithDevices(t, img)

				out := &testBuffer{}
				w := erofs.Create(out, erofs.WithBuildTime(corpus.BuildTime, 0))

				if err := errors.Join(w.CopyFrom(src, opts...), w.Close()); err != nil {
					t.Fatal(err)
				}

				ref, err := erofsspec.Parse(out.Bytes())
				if err != nil {
					t.Fatal(err)
				}

				in, err := ref.Resolve("f00000", 0)
				if err != nil {
					t.Fatal(err)
				}

				var got []string
				for _, x := range in.Xattrs {
					got = append(got, x.Name()+"="+string(x.Value))
				}

				var want []string
				for _, name := range []string{"security.d", "trusted.b", "trusted.f", "user.a", "user.c", "user.e"} {
					want = append(want, name+"="+attrs[name])
				}

				if strings.Join(got, "\n") != strings.Join(want, "\n") {
					t.Errorf(
						"the image has the attributes\n%s\nwant\n%s",
						strings.Join(got, "\n"),
						strings.Join(want, "\n"),
					)
				}
			})
		}
	}
}

// TestContractCopyRefusesAnAttributeListedTwiceWhereverItIs: an inode that
// lists one attribute name twice is refused by a copy, ErrCorrupt, as it is
// by Stat, with other names between the two as well as side by side.
func TestContractCopyRefusesAnAttributeListedTwiceWhereverItIs(t *testing.T) {
	t.Parallel()

	one := func(suffix string) corpus.AXattr {
		return corpus.AXattr{Index: 1, Suffix: suffix, Value: []byte("a value")}
	}

	for layout, inline := range map[string][]corpus.AXattr{
		"side by side": {one("a"), one("a"), one("b")},
		"apart":        {one("b"), one("a"), one("c"), one("b")},
	} {
		img := corpus.Assemble(corpus.Layout{BlockBits: 12, Entries: []corpus.AEntry{{
			Name: "f", Mode: 0o100644, Nlink: 1, Inline: inline,
		}}})

		for route, opts := range copyRoutes() {
			t.Run(layout+", "+route, func(t *testing.T) {
				t.Parallel()

				src := openWithDevices(t, img)

				err := erofs.Create(&testBuffer{}).CopyFrom(src, opts...)
				if !errors.Is(err, erofs.ErrCorrupt) {
					t.Errorf("CopyFrom: %v; want ErrCorrupt", err)
				}
			})
		}
	}
}

// TestContractAFileRemovedAfterACopyTakesItsAttributesWithIt: what a Writer
// holds is what its tree has. Two thousand files that each have four
// kilobytes of attribute of their own are eight megabytes held after the
// copy, and under a tenth of that once the files are removed.
//
//nolint:paralleltest // measures what the package allocated; a parallel test's would count in it
func TestContractAFileRemovedAfterACopyTakesItsAttributesWithIt(t *testing.T) {
	const files = 2000

	img := attributedImage(t, files, func(i int) map[string]string {
		return map[string]string{"user.own": strings.Repeat(fmt.Sprintf("%07d ", i), 500)}
	})

	for route, opts := range copyRoutes() {
		t.Run(route, func(t *testing.T) {
			src := openWithDevices(t, img)

			w, held := holding(t, &testBuffer{}, func(w *erofs.Writer) error { return w.CopyFrom(src, opts...) })

			if held < files*4000 {
				t.Fatalf("the copy holds %d bytes; the test wants the attributes held, %d at least", held, files*4000)
			}

			// What the removals free is of the first measure, where every
			// allocation was in the profile: all of it is taken off.
			freed, err := leftBy(func() error {
				for i := range files {
					if err := w.Remove(fmt.Sprintf("/f%05d", i)); err != nil {
						return err
					}
				}

				return nil
			})
			if err != nil {
				t.Fatal(err)
			}

			if left := held + freed; left > held/10 {
				t.Errorf(
					"the Writer holds %d bytes of the %d it held before its files were removed; want under a tenth",
					left,
					held,
				)
			}

			if err := w.Close(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// TestContractCopyOfFilesWithAttributesOfTheirOwn: files that have one
// attribute in common and one of their own are copied each with its own,
// among files that have the common one alone.
func TestContractCopyOfFilesWithAttributesOfTheirOwn(t *testing.T) {
	t.Parallel()

	const files = 40

	// Every other file has the label alone; the rest add one of their own.
	attrs := func(i int) map[string]string {
		m := map[string]string{"security.selinux": "system_u:object_r:usr_t:s0"}
		if i%2 == 1 {
			m["user.id"] = fmt.Sprintf("file %d", i)
		}

		return m
	}

	img := attributedImage(t, files, attrs)

	for route, opts := range copyRoutes() {
		t.Run(route, func(t *testing.T) {
			t.Parallel()

			src := openWithDevices(t, img)

			out := &testBuffer{}
			w := erofs.Create(out, erofs.WithBuildTime(corpus.BuildTime, 0))

			if err := errors.Join(w.CopyFrom(src, opts...), w.Close()); err != nil {
				t.Fatal(err)
			}

			copied, err := erofs.Open(bytes.NewReader(out.Bytes()))
			if err != nil {
				t.Fatal(err)
			}

			for i := range files {
				name := fmt.Sprintf("f%05d", i)

				info, err := fs.Stat(copied, name)
				if err != nil {
					t.Fatal(err)
				}

				if st, ok := info.Sys().(*erofs.Stat); !ok || !maps.Equal(st.Xattrs, attrs(i)) {
					t.Errorf("%s: Sys() is %v; want the attributes %v", name, info.Sys(), attrs(i))
				}
			}
		})
	}
}

// TestContractCopyHoldsOnceAValueFilesNameAmongOthers: files whose
// attributes differ may still have nearly all of them in common, as the
// files that name the entries of an image's shared area do, each a list of
// its own. A copy holds each name and each value once. Two hundred shared
// attributes of 1100 bytes, and four hundred files that each name all but
// one, are an image of 640 KiB: the copy holds under three times that,
// where a copy of each file's own values is over seventy times.
//
//nolint:paralleltest // measures what the package allocated; a parallel test's would count in it
func TestContractCopyHoldsOnceAValueFilesNameAmongOthers(t *testing.T) {
	const (
		attrs = 200
		files = 400
	)

	l := corpus.Layout{BlockBits: 16, Extended: true}

	for i := range attrs {
		l.Shared = append(l.Shared, corpus.AXattr{
			Index: 1, Suffix: fmt.Sprintf("a%03d", i), Value: bytes.Repeat([]byte{byte('a' + i%26)}, 1100),
		})
	}

	for n := range files {
		ids := make([]int, 0, attrs-1)

		for i := range attrs {
			if i != n%attrs {
				ids = append(ids, i)
			}
		}

		l.Entries = append(l.Entries, corpus.AEntry{
			Name: fmt.Sprintf("f%03d", n), Mode: 0o100644, Nlink: 1, SharedIDs: ids,
		})
	}

	img := corpus.Assemble(l)

	for route, opts := range copyRoutes() {
		t.Run(route, func(t *testing.T) {
			if held := heldByCopy(t, img, opts...); held > int64(3*len(img)) {
				t.Errorf("the copy of an image of %d bytes holds %d, %d times as much; want under 3 times",
					len(img), held, held/int64(len(img)))
			}
		})
	}
}
