package migrate

import "testing"

func TestMapPathWindows(t *testing.T) {
	cases := []struct{ orig, rel, want string }{
		{`C:\Users\Richard\Documents\Taxes\a.pdf`, `Documents/Taxes/a.pdf`, "Documents/Taxes/a.pdf"},
		{`C:\Users\Richard\OneDrive\Pictures\p.jpg`, `Pictures/p.jpg`, "Pictures/p.jpg"},
		{`C:\Users\Richard\OneDrive - Personal\Desktop\d.txt`, `Desktop/d.txt`, "Desktop/d.txt"},
		{`C:\Users\Richard\Downloads\x.zip`, `Downloads/x.zip`, "Downloads/x.zip"},
		{`C:\Users\Richard\Music\m.mp3`, `Music/m.mp3`, "Music/m.mp3"},
		{`C:\Users\Richard\Videos\v.mp4`, `Videos/v.mp4`, "Videos/v.mp4"},
		{`D:\Backups\stuff\f.txt`, `stuff/f.txt`, "Restored-from-Windows/stuff/f.txt"},
		{`C:\Users\Richard\Documents\My Music\n.txt`, `Documents/My Music/n.txt`, "Documents/My Music/n.txt"},
	}
	for _, c := range cases {
		got, cat := MapPath(c.orig, c.rel)
		if got != c.want {
			t.Errorf("MapPath(%q,%q)=%q (%s), want %q", c.orig, c.rel, got, cat, c.want)
		}
	}
}
