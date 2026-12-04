-- PLX fixture rows from the synthetic reference-count old sample (GCC x86-64).
-- Only patchlens_case and its referenced helpers are retained.

INSERT INTO meta (key, value) VALUES
  ('schema_version', '1'),
  ('backend', 'ghidra'),
  ('backend_version', '12.1.4'),
  ('analysis_options', '{}'),
  ('patchlens_version', '0.1.0'),
  ('created_at', '2000-01-01T00:00:00Z');

INSERT INTO program (sha256, file_name, file_size, format, arch, bits, endian, image_base, compiler, symbol_source, debug_id, version_info) VALUES
  ('7bf73342bb8a8d62f6083498ad1becfe78389b18b8eb9c28f335c7ca47d7480b', 'reference-count-old.so', 19160, 'elf', 'x86_64', 64, 'le', 1048576, 'unknown', 'dwarf', 'f9775ffa602b09ea9e0f0c018d6042ddd4448b22', NULL);

INSERT INTO function (id, entry_rva, name, name_source, demangled, size, n_blocks, n_insns, flags) VALUES
  (1, 4704, 'patchlens_case', 'dwarf', NULL, 22, 1, 6, 64);

INSERT INTO function_chunk (function_id, start_rva, end_rva) VALUES
  (1, 4704, 4726);

INSERT INTO block (id, function_id, start_rva, end_rva, n_insns, flags) VALUES
  (1, 1, 4704, 4726, 6, 3);

INSERT INTO insn (block_id, idx, rva, bytes, mnemonic, operands, norm) VALUES
  (1, 0, 4704, X'f30f1efa', 'ENDBR64', '', 'endbr64'),
  (1, 1, 4708, X'c74424fc01000000', 'MOV', 'dword ptr [RSP + -0x4], 0x1', 'mov var0 0x1'),
  (1, 2, 4716, X'8b4424fc', 'MOV', 'EAX, dword ptr [RSP + -0x4]', 'mov eax var0'),
  (1, 3, 4720, X'83e73f', 'AND', 'EDI, 0x3f', 'and edi 0x3f'),
  (1, 4, 4723, X'01f8', 'ADD', 'EAX, EDI', 'add eax edi'),
  (1, 5, 4725, X'c3', 'RET', '', 'ret');

INSERT INTO ref (function_id, block_id, insn_rva, kind, value) VALUES
  (1, 1, 4708, 'const', '0x1'),
  (1, 1, 4720, 'const', '0x3f');

INSERT INTO ir_summary (function_id, ir_kind, op_hist) VALUES
  (1, 'pcode', '{"COPY":4,"INT_ADD":4,"INT_AND":5,"INT_CARRY":1,"INT_EQUAL":4,"INT_SCARRY":1,"INT_SLESS":2,"INT_ZEXT":3,"LOAD":2,"POPCOUNT":2,"RETURN":1,"STORE":1}');
