-- PLX fixture rows from the synthetic feature-flag old sample (GCC x86-64).
-- Only patchlens_case and its referenced helpers are retained.

INSERT INTO meta (key, value) VALUES
  ('schema_version', '1'),
  ('backend', 'ghidra'),
  ('backend_version', '12.1.4'),
  ('analysis_options', '{}'),
  ('patchlens_version', '0.1.0'),
  ('created_at', '2000-01-01T00:00:00Z');

INSERT INTO program (sha256, file_name, file_size, format, arch, bits, endian, image_base, compiler, symbol_source, debug_id, version_info) VALUES
  ('497c4ef3bf91228574c508168ceea07effe523244d45ae62691b28333177e1c3', 'feature-flag-old.so', 18824, 'elf', 'x86_64', 64, 'le', 1048576, 'unknown', 'dwarf', 'a4aaee98514750a7a0045bd00ac983f69195f792', NULL);

INSERT INTO function (id, entry_rva, name, name_source, demangled, size, n_blocks, n_insns, flags) VALUES
  (1, 4464, 'LegacyMode', 'dwarf', NULL, 6, 1, 3, 0),
  (2, 4480, 'patchlens_case', 'dwarf', NULL, 2, 1, 1, 64);

INSERT INTO function_chunk (function_id, start_rva, end_rva) VALUES
  (1, 4464, 4470),
  (2, 4480, 4482);

INSERT INTO block (id, function_id, start_rva, end_rva, n_insns, flags) VALUES
  (1, 1, 4464, 4470, 3, 3),
  (2, 2, 4480, 4482, 1, 1);

INSERT INTO insn (block_id, idx, rva, bytes, mnemonic, operands, norm) VALUES
  (1, 0, 4464, X'89f8', 'MOV', 'EAX, EDI', 'mov eax edi'),
  (1, 1, 4466, X'83e007', 'AND', 'EAX, 0x7', 'and eax 0x7'),
  (1, 2, 4469, X'c3', 'RET', '', 'ret'),
  (2, 0, 4480, X'ebee', 'JMP', '0x00101170', 'jmp fn:1');

INSERT INTO call (caller_id, site_index, site_rva, callee_id, callee_ext, kind) VALUES
  (2, 0, 4480, 1, NULL, 'tail');

INSERT INTO ref (function_id, block_id, insn_rva, kind, value) VALUES
  (1, 1, 4466, 'const', '0x7');

INSERT INTO ir_summary (function_id, ir_kind, op_hist) VALUES
  (1, 'pcode', '{"COPY":3,"INT_ADD":1,"INT_AND":3,"INT_EQUAL":2,"INT_SLESS":1,"INT_ZEXT":2,"LOAD":1,"POPCOUNT":1,"RETURN":1}'),
  (2, 'pcode', '{"BRANCH":1}');
