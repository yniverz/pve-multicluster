package mock

import (
	"fmt"
	"path"
	"strings"
)

// Import sources: OVA/OVF files on import storages and guests on ESXi storages. PVE reads their
// metadata (GET …/import-metadata) and the import wizard turns it into one create call whose disks
// use import-from. Observed on 9.3.1 with an uploaded OVA: the volume parameter has no storage
// prefix ("import/x.ova"), disks of an OVA are addressed as "<ova volid>/<file>", an EFI guest
// gets "efidisk0": 1 plus an efi-state-lost warning, CD drives are dropped, the NICs carry only
// their model, and create-args values are strings. Disks inside an OVA must be extracted first, to
// a file-based storage with 'images' content (import-working-storage, default: the OVA's storage).

type importDisk struct {
	Key  string // scsi0, sata1, …
	File string // file name next to the descriptor (or inside the OVA)
	Size int64
}

type importNIC struct {
	Key   string
	Model string
	MAC   string // ESXi only
}

type importWarn struct{ Type, Key, Value string }

type importMeta struct {
	Disks    []importDisk
	EFI      bool
	Net      []importNIC
	Args     map[string]string
	Warnings []importWarn
}

// importDiskVolID is the volume ID a create call imports a disk of this source from.
func importDiskVolID(src *volume, d importDisk) string {
	if src.Format == "ova" {
		return src.VolID + "/" + d.File
	}
	store, rel, _ := strings.Cut(src.VolID, ":")
	return store + ":" + path.Join(path.Dir(rel), d.File)
}

// metaOf returns the metadata of an import source; OVA/OVF files without scenario metadata (an
// upload) describe one plain guest named after the file.
func metaOf(v *volume) *importMeta {
	if v.Import != nil {
		return v.Import
	}
	if v.Format != "ova" && v.Format != "ovf" {
		return nil
	}
	name := strings.TrimSuffix(path.Base(v.VolID), "."+v.Format)
	m := &importMeta{
		Disks: []importDisk{{Key: "scsi0", File: name + "-disk1.vmdk", Size: max(v.Size*3, 1<<30)}},
		Net:   []importNIC{{Key: "net0", Model: "e1000"}},
		Args:  map[string]string{"name": name, "memory": "1024", "cores": "1", "ostype": "other", "boot": "order=scsi0"},
	}
	if v.Format == "ova" {
		m.Warnings = []importWarn{{Type: "ova-needs-extracting"}}
	}
	return m
}

func handleImportMetadata(c *ctx) (any, *apiError) {
	_, st, err := c.nodeStorage()
	if err != nil {
		return nil, err
	}
	rel := c.str("volume")
	if rel == "" {
		return nil, paramErr1("volume", "property is missing and it is not optional")
	}
	if strings.Contains(rel, ":") {
		return nil, internalErr("unable to parse directory volume name '%s'", rel)
	}
	v := c.s.findVolume(st.ID + ":" + rel)
	var m *importMeta
	if v != nil {
		m = metaOf(v)
	}
	if m == nil {
		return nil, internalErr("volume '%s:%s' does not exist", st.ID, rel)
	}
	disks := map[string]any{}
	for _, d := range m.Disks {
		disks[d.Key] = map[string]any{"volid": importDiskVolID(v, d), "size": d.Size}
	}
	if m.EFI {
		disks["efidisk0"] = 1
	}
	nets := map[string]any{}
	for _, n := range m.Net {
		e := map[string]any{"model": n.Model}
		if n.MAC != "" {
			e["macaddr"] = n.MAC
		}
		nets[n.Key] = e
	}
	args := map[string]any{}
	for k, val := range m.Args {
		args[k] = val
	}
	warns := []map[string]any{}
	for _, w := range m.Warnings {
		e := map[string]any{"type": w.Type}
		if w.Key != "" {
			e["key"] = w.Key
		}
		if w.Value != "" {
			e["value"] = w.Value
		}
		warns = append(warns, e)
	}
	src := rel
	if st.Type == "esxi" {
		src = "esxi"
	}
	return map[string]any{"type": "vm", "source": src, "create-args": args, "disks": disks, "net": nets, "warnings": warns}, nil
}

// importSource finds the disk an import-from value names inside an import source.
func (s *Server) importSource(volid string) (*volume, *importDisk) {
	store, _, _ := strings.Cut(volid, ":")
	for _, v := range s.st.volumes {
		if v.Storage != store || v.Content != "import" {
			continue
		}
		m := metaOf(v)
		if m == nil {
			continue
		}
		for i := range m.Disks {
			if importDiskVolID(v, m.Disks[i]) == volid {
				return v, &m.Disks[i]
			}
		}
	}
	return nil, nil
}

var fileStorageTypes = map[string]bool{"dir": true, "nfs": true, "cifs": true, "glusterfs": true, "btrfs": true, "cephfs": true}

// checkImportWorkingStorage refuses a create call that imports from an OVA without a usable
// storage to extract it to (9.3.1 names the disk when the storage is the default, else the
// parameter).
func (s *Server) checkImportWorkingStorage(c *ctx) *apiError {
	param := c.str("import-working-storage")
	for _, k := range sortedKeys(c.params) {
		if !isDiskKey("qemu", k) {
			continue
		}
		src := parseProp(c.params[k]).get("import-from")
		if src == "" {
			continue
		}
		ova, _ := s.importSource(src)
		if ova == nil || ova.Format != "ova" {
			continue
		}
		ws, key := param, "import-working-storage"
		if ws == "" {
			ws, key = ova.Storage, k
		}
		st := s.storageByID(ws)
		if st == nil {
			return paramErr1(key, fmt.Sprintf("storage '%s' does not exist", ws))
		}
		if !contentHas(st.Content, "images") || !fileStorageTypes[st.Type] {
			return paramErr1(key, fmt.Sprintf("import working storage '%s' does not support 'images' content type or is not file based.", ws))
		}
	}
	return nil
}

// importLines describes the copy of imported disks in the create task log.
func importLines(s *Server, vmid int, imports map[string]string, workStore string) []taskLine {
	var out []taskLine
	for _, k := range sortedKeys(imports) {
		src := imports[k]
		ova, d := s.importSource(src)
		if ova != nil && ova.Format == "ova" {
			ws := workStore
			if ws == "" {
				ws = ova.Storage
			}
			out = append(out, taskLine{150e6, "extracting " + src},
				taskLine{150e6, fmt.Sprintf("finished extracting to %s:%d/vm-%d-disk-x.vmdk", ws, vmid, vmid)})
		}
		size := int64(0)
		if d != nil {
			size = d.Size
		}
		out = append(out, taskLine{150e6, fmt.Sprintf("create full clone of drive (%s)", src)},
			taskLine{200e6, fmt.Sprintf("transferred %s of %s (100.00%%)", humanSize(size), humanSize(size))})
	}
	return out
}

func humanSize(b int64) string {
	switch {
	case b >= 1<<30:
		return fmt.Sprintf("%.1f GiB", float64(b)/(1<<30))
	case b >= 1<<20:
		return fmt.Sprintf("%.1f MiB", float64(b)/(1<<20))
	default:
		return fmt.Sprintf("%.1f KiB", float64(b)/(1<<10))
	}
}
