-- PLX fixture rows from the synthetic added-length-check old sample (GCC x86-64).
-- Only patchlens_case and its referenced helpers are retained.

INSERT INTO meta (key, value) VALUES
  ('schema_version', '1'),
  ('backend', 'ghidra'),
  ('backend_version', '12.1.4'),
  ('analysis_options', '{}'),
  ('patchlens_version', '0.1.0'),
  ('created_at', '2000-01-01T00:00:00Z');

INSERT INTO program (sha256, file_name, file_size, format, arch, bits, endian, image_base, compiler, symbol_source, debug_id, version_info) VALUES
  ('a9d61b65a11d4cbf270e7215a5a5e4fcefbb114af24f5e2925caedbb0b01839a', 'added-length-check-old.so', 18904, 'elf', 'x86_64', 64, 'le', 1048576, 'unknown', 'dwarf', '74b7105562bc8a2374f56e8c6084379d4fa4539e', NULL);

INSERT INTO function (id, entry_rva, name, name_source, demangled, size, n_blocks, n_insns, flags) VALUES
  (1, 4464, 'CountValue', 'dwarf', NULL, 7, 1, 3, 0),
  (2, 4480, 'patchlens_case', 'dwarf', NULL, 2, 1, 1, 64);

INSERT INTO function_chunk (function_id, start_rva, end_rva) VALUES
  (1, 4464, 4471),
  (2, 4480, 4482);

INSERT INTO block (id, function_id, start_rva, end_rva, n_insns, flags) VALUES
  (1, 1, 4464, 4471, 3, 3),
  (2, 2, 4480, 4482, 1, 1);

INSERT INTO insn (block_id, idx, rva, bytes, mnemonic, operands, norm) VALUES
  (1, 0, 4464, X'83e73f', 'AND', 'EDI, 0x3f', 'and edi 0x3f'),
  (1, 1, 4467, X'8d4701', 'LEA', 'EAX, [RDI + 0x1]', 'lea eax [ rdi + 0x1 ]'),
  (1, 2, 4470, X'c3', 'RET', '', 'ret'),
  (2, 0, 4480, X'ebee', 'JMP', '0x00101170', 'jmp fn:1');

INSERT INTO call (caller_id, site_index, site_rva, callee_id, callee_ext, kind) VALUES
  (2, 0, 4480, 1, NULL, 'tail');

INSERT INTO ref (function_id, block_id, insn_rva, kind, value) VALUES
  (1, 1, 4464, 'const', '0x3f');

INSERT INTO ir_summary (function_id, ir_kind, op_hist) VALUES
  (1, 'pcode', '{"COPY":2,"INT_ADD":2,"INT_AND":3,"INT_EQUAL":2,"INT_SLESS":1,"INT_ZEXT":2,"LOAD":1,"POPCOUNT":1,"RETURN":1,"SUBPIECE":1}'),
  (2, 'pcode', '{"BRANCH":1}');
