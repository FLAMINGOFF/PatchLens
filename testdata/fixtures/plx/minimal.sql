-- Handwritten rows for three synthetic x86_64 functions.
INSERT INTO meta (key, value) VALUES
  ('schema_version', '1'),
  ('backend', 'synthetic'),
  ('backend_version', '1'),
  ('analysis_options', '{}'),
  ('patchlens_version', '0.1.0'),
  ('created_at', '2000-01-01T00:00:00Z');

INSERT INTO program (sha256, file_name, file_size, format, arch, bits, endian, image_base, symbol_source)
VALUES ('afd8a5c9aef9c909c0e499cb001af719f0bf839733bdd211417147dd0ac86e09',
        'minimal.bin', 22, 'raw', 'x86_64', 64, 'le', 0x400000, 'none');

INSERT INTO function (id, entry_rva, name, name_source, size, n_blocks, n_insns) VALUES
  (1,  0, 'return_zero', 'inferred', 3, 1, 2),
  (2,  4, 'return_one', 'inferred', 6, 1, 2),
  (3, 16, 'call_return_one', 'inferred', 6, 2, 2);

INSERT INTO function_chunk (function_id, start_rva, end_rva) VALUES
  (1,  0,  3),
  (2,  4, 10),
  (3, 16, 22);

INSERT INTO block (id, function_id, start_rva, end_rva, n_insns, flags) VALUES
  (1, 1,  0,  3, 2, 3),
  (2, 2,  4, 10, 2, 3),
  (3, 3, 16, 21, 1, 1),
  (4, 3, 21, 22, 1, 2);

INSERT INTO insn (block_id, idx, rva, bytes, mnemonic, operands, norm) VALUES
  (1, 0,  0, X'31c0', 'xor', 'eax, eax', 'xor eax eax'),
  (1, 1,  2, X'c3', 'ret', '', 'ret'),
  (2, 0,  4, X'b801000000', 'mov', 'eax, 1', 'mov eax 1'),
  (2, 1,  9, X'c3', 'ret', '', 'ret'),
  (3, 0, 16, X'e8efffffff', 'call', '0x400004', 'call fn:2'),
  (4, 0, 21, X'c3', 'ret', '', 'ret');

INSERT INTO edge (src_block, dst_block, kind) VALUES (3, 4, 'fallthrough');
INSERT INTO call (caller_id, site_index, site_rva, callee_id, kind) VALUES (3, 0, 16, 2, 'direct');
