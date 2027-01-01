package finalmask

import (
	"context"
	"encoding/json"
	"fmt"
	"net"

	C "github.com/metacubex/mihomo/constant"
	sudokuobfs "github.com/metacubex/mihomo/transport/sudoku/obfs/sudoku"
)

func init() {
	RegisterTCP("sudoku", buildSudokuTCP, true)
}

type sudokuTCPMask struct {
	table *sudokuobfs.Table
	pMin  int
	pMax  int
}

func buildSudokuTCP(raw json.RawMessage) (TCPMask, error) {
	var cfg struct {
		Password         string   `json:"password"`
		ASCII            string   `json:"ascii"`
		CustomTable      string   `json:"customTable"`
		LegacyCustomTbl  string   `json:"custom_table"`
		CustomTables     []string `json:"customTables"`
		LegacyCustomTbls []string `json:"custom_tables"`
		PaddingMin       int      `json:"paddingMin"`
		LegacyPaddingMin int      `json:"padding_min"`
		PaddingMax       int      `json:"paddingMax"`
		LegacyPaddingMax int      `json:"padding_max"`
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return nil, err
	}
	if cfg.Password == "" {
		return nil, fmt.Errorf("sudoku: password is required")
	}
	mode := cfg.ASCII
	if mode == "" {
		mode = "prefer_entropy"
	}
	var patterns []string
	if len(cfg.CustomTables) > 0 {
		patterns = cfg.CustomTables
	} else if len(cfg.LegacyCustomTbls) > 0 {
		patterns = cfg.LegacyCustomTbls
	} else if cfg.CustomTable != "" {
		patterns = []string{cfg.CustomTable}
	} else if cfg.LegacyCustomTbl != "" {
		patterns = []string{cfg.LegacyCustomTbl}
	}
	ts, err := sudokuobfs.NewTableSet(cfg.Password, mode, patterns)
	if err != nil {
		return nil, fmt.Errorf("sudoku: %w", err)
	}
	tables := ts.Candidates()
	if len(tables) == 0 {
		return nil, fmt.Errorf("sudoku: no valid tables")
	}
	pMin := cfg.PaddingMin
	if pMin == 0 {
		pMin = cfg.LegacyPaddingMin
	}
	pMax := cfg.PaddingMax
	if pMax == 0 {
		pMax = cfg.LegacyPaddingMax
	}
	if pMax < pMin {
		pMax = pMin
	}
	return &sudokuTCPMask{
		table: tables[0],
		pMin:  pMin,
		pMax:  pMax,
	}, nil
}

func (m *sudokuTCPMask) WrapConn(_ context.Context, conn net.Conn, _ string, _ C.Dialer, _ DialMeta) (net.Conn, error) {
	return sudokuobfs.NewConn(conn, m.table, m.pMin, m.pMax, false), nil
}
