-- PLX fixture rows from the synthetic signed-to-unsigned old sample (GCC x86-64).
-- Only patchlens_case and its referenced helpers are retained.

INSERT INTO meta (key, value) VALUES
  ('schema_version', '1'),
  ('backend', 'ghidra'),
  ('backend_version', '12.1.4'),
  ('analysis_options', '{}'),
  ('patchlens_version', '0.1.0'),
  ('created_at', '2000-01-01T00:00:00Z');

INSERT INTO program (sha256, file_name, file_size, format, arch, bits, endian, image_base, compiler, symbol_source, debug_id, version_info) VALUES
  ('73f639597bf343ed30ff707289d71231dd626f1b5c2d1dafc3014c3fa6016eac', 'signed-to-unsigned-old.so', 19144, 'elf', 'x86_64', 64, 'le', 1048576, 'unknown', 'dwarf', '71011912886bd36460819318fc160582ac011f7a', NULL);

INSERT INTO function (id, entry_rva, name, name_source, demangled, size, n_blocks, n_insns, flags) VALUES
  (1, 4704, 'AcceptedValue', 'dwarf', NULL, 6, 1, 3, 0),
  (2, 4720, 'patchlens_case', 'dwarf', NULL, 17, 3, 6, 96);

INSERT INTO function_chunk (function_id, start_rva, end_rva) VALUES
  (1, 4704, 4710),
  (2, 4720, 4731),
  (2, 4736, 4742);

INSERT INTO block (id, function_id, start_rva, end_rva, n_insns, flags) VALUES
  (1, 1, 4704, 4710, 3, 3),
  (2, 2, 4720, 4729, 3, 1),
  (3, 2, 4729, 4731, 1, 8),
  (4, 2, 4736, 4742, 2, 2);

INSERT INTO insn (block_id, idx, rva, bytes, mnemonic, operands, norm) VALUES
  (1, 0, 4704, X'89f8', 'MOV', 'EAX, EDI', 'mov eax edi'),
  (1, 1, 4706, X'83e03f', 'AND', 'EAX, 0x3f', 'and eax 0x3f'),
  (1, 2, 4709, X'c3', 'RET', '', 'ret'),
  (2, 0, 4720, X'f30f1efa', 'ENDBR64', '', 'endbr64'),
  (2, 1, 4724, X'83ff18', 'CMP', 'EDI, 0x18', 'cmp edi 0x18'),
  (2, 2, 4727, X'7f07', 'JG', '0x00101280', 'jg bb:2'),
  (3, 0, 4729, X'ebe5', 'JMP', '0x00101260', 'jmp fn:1'),
  (4, 0, 4736, X'b8eaffffff', 'MOV', 'EAX, 0xffffffea', 'mov rax imm'),
  (4, 1, 4741, X'c3', 'RET', '', 'ret');

INSERT INTO edge (src_block, dst_block, kind, case_idx) VALUES
  (2, 3, 'false', -1),
  (2, 4, 'true', -1);

INSERT INTO call (caller_id, site_index, site_rva, callee_id, callee_ext, kind) VALUES
  (2, 0, 4729, 1, NULL, 'direct');

INSERT INTO ref (function_id, block_id, insn_rva, kind, value) VALUES
  (1, 1, 4706, 'const', '0x3f'),
  (2, 2, 4724, 'const', '0x18'),
  (2, 4, 4736, 'const', '0xffffffea');

INSERT INTO ir_summary (function_id, ir_kind, op_hist) VALUES
  (1, 'pcode', '{"COPY":3,"INT_ADD":1,"INT_AND":3,"INT_EQUAL":2,"INT_SLESS":1,"INT_ZEXT":2,"LOAD":1,"POPCOUNT":1,"RETURN":1}'),
  (2, 'pcode', '{"BOOL_AND":1,"BOOL_NEGATE":1,"BRANCH":1,"CBRANCH":1,"COPY":2,"INT_ADD":1,"INT_AND":2,"INT_EQUAL":3,"INT_LESS":1,"INT_SBORROW":1,"INT_SLESS":1,"INT_SUB":1,"LOAD":1,"POPCOUNT":1,"RETURN":1}');
