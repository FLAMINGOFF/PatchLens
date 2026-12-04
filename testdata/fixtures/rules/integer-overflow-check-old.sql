-- PLX fixture rows from the synthetic integer-overflow-check old sample (GCC x86-64).
-- Only patchlens_case and its referenced helpers are retained.

INSERT INTO meta (key, value) VALUES
  ('schema_version', '1'),
  ('backend', 'ghidra'),
  ('backend_version', '12.1.4'),
  ('analysis_options', '{}'),
  ('patchlens_version', '0.1.0'),
  ('created_at', '2000-01-01T00:00:00Z');

INSERT INTO program (sha256, file_name, file_size, format, arch, bits, endian, image_base, compiler, symbol_source, debug_id, version_info) VALUES
  ('24990e24c55efc0fcccef8f35db8b6cfe781b8d964fd3c5a923b4d89a5809b53', 'integer-overflow-check-old.so', 18760, 'elf', 'x86_64', 64, 'le', 1048576, 'unknown', 'dwarf', 'f9eedbe38275988591a7b3a0afcf92d28250816a', NULL);

INSERT INTO function (id, entry_rva, name, name_source, demangled, size, n_blocks, n_insns, flags) VALUES
  (1, 4464, 'patchlens_case', 'dwarf', NULL, 16, 1, 6, 64);

INSERT INTO function_chunk (function_id, start_rva, end_rva) VALUES
  (1, 4464, 4480);

INSERT INTO block (id, function_id, start_rva, end_rva, n_insns, flags) VALUES
  (1, 1, 4464, 4480, 6, 3);

INSERT INTO insn (block_id, idx, rva, bytes, mnemonic, operands, norm) VALUES
  (1, 0, 4464, X'89f8', 'MOV', 'EAX, EDI', 'mov eax edi'),
  (1, 1, 4466, X'c1e808', 'SHR', 'EAX, 0x8', 'shr eax 0x8'),
  (1, 2, 4469, X'83e00f', 'AND', 'EAX, 0xf', 'and eax 0xf'),
  (1, 3, 4472, X'8d440701', 'LEA', 'EAX, [RDI + RAX*0x1 + 0x1]', 'lea eax [ rdi + rax * 0x1 + 0x1 ]'),
  (1, 4, 4476, X'0fb6c0', 'MOVZX', 'EAX, AL', 'movzx eax al'),
  (1, 5, 4479, X'c3', 'RET', '', 'ret');

INSERT INTO ref (function_id, block_id, insn_rva, kind, value) VALUES
  (1, 1, 4466, 'const', '0x8'),
  (1, 1, 4469, 'const', '0xf');

INSERT INTO ir_summary (function_id, ir_kind, op_hist) VALUES
  (1, 'pcode', '{"BOOL_NEGATE":5,"COPY":8,"INT_ADD":3,"INT_AND":13,"INT_EQUAL":6,"INT_MULT":5,"INT_NOTEQUAL":2,"INT_OR":5,"INT_RIGHT":2,"INT_SLESS":3,"INT_SUB":1,"INT_ZEXT":6,"LOAD":1,"POPCOUNT":2,"RETURN":1,"SUBPIECE":1}');
