-- PLX fixture rows from the synthetic added-length-check new sample (GCC x86-64).
-- Only patchlens_case and its referenced helpers are retained.

INSERT INTO meta (key, value) VALUES
  ('schema_version', '1'),
  ('backend', 'ghidra'),
  ('backend_version', '12.1.4'),
  ('analysis_options', '{}'),
  ('patchlens_version', '0.1.0'),
  ('created_at', '2000-01-01T00:00:00Z');

INSERT INTO program (sha256, file_name, file_size, format, arch, bits, endian, image_base, compiler, symbol_source, debug_id, version_info) VALUES
  ('414420a1fd2ccc47ad1126880e2b780f7c092e1094fbebc03f29aa44db313ff2', 'added-length-check-new.so', 18856, 'elf', 'x86_64', 64, 'le', 1048576, 'unknown', 'dwarf', '627da015cf42a6aaeca3fd1f4cd724dc7b352be5', NULL);

INSERT INTO function (id, entry_rva, name, name_source, demangled, size, n_blocks, n_insns, flags) VALUES
  (1, 4464, 'CountValue', 'dwarf', NULL, 4, 1, 2, 0),
  (2, 4480, 'patchlens_case', 'dwarf', NULL, 13, 3, 5, 96);

INSERT INTO function_chunk (function_id, start_rva, end_rva) VALUES
  (1, 4464, 4468),
  (2, 4480, 4487),
  (2, 4496, 4502);

INSERT INTO block (id, function_id, start_rva, end_rva, n_insns, flags) VALUES
  (1, 1, 4464, 4468, 2, 3),
  (2, 2, 4480, 4485, 2, 1),
  (3, 2, 4485, 4487, 1, 8),
  (4, 2, 4496, 4502, 2, 2);

INSERT INTO insn (block_id, idx, rva, bytes, mnemonic, operands, norm) VALUES
  (1, 0, 4464, X'8d4701', 'LEA', 'EAX, [RDI + 0x1]', 'lea eax [ rdi + 0x1 ]'),
  (1, 1, 4467, X'c3', 'RET', '', 'ret'),
  (2, 0, 4480, X'83ff20', 'CMP', 'EDI, 0x20', 'cmp edi 0x20'),
  (2, 1, 4483, X'770b', 'JA', '0x00101190', 'ja bb:2'),
  (3, 0, 4485, X'ebe9', 'JMP', '0x00101170', 'jmp fn:1'),
  (4, 0, 4496, X'b8eaffffff', 'MOV', 'EAX, 0xffffffea', 'mov rax imm'),
  (4, 1, 4501, X'c3', 'RET', '', 'ret');

INSERT INTO edge (src_block, dst_block, kind, case_idx) VALUES
  (2, 3, 'false', -1),
  (2, 4, 'true', -1);

INSERT INTO call (caller_id, site_index, site_rva, callee_id, callee_ext, kind) VALUES
  (2, 0, 4485, 1, NULL, 'direct');

INSERT INTO ref (function_id, block_id, insn_rva, kind, value) VALUES
  (2, 2, 4480, 'const', '0x20'),
  (2, 4, 4496, 'const', '0xffffffea');

INSERT INTO ir_summary (function_id, ir_kind, op_hist) VALUES
  (1, 'pcode', '{"INT_ADD":2,"INT_ZEXT":1,"LOAD":1,"RETURN":1,"SUBPIECE":1}'),
  (2, 'pcode', '{"BOOL_NEGATE":1,"BOOL_OR":1,"BRANCH":1,"CBRANCH":1,"COPY":2,"INT_ADD":1,"INT_AND":2,"INT_EQUAL":2,"INT_LESS":1,"INT_SBORROW":1,"INT_SLESS":1,"INT_SUB":1,"LOAD":1,"POPCOUNT":1,"RETURN":1}');
