-- PLX fixture rows from the synthetic integer-overflow-check new sample (GCC x86-64).
-- Only patchlens_case and its referenced helpers are retained.

INSERT INTO meta (key, value) VALUES
  ('schema_version', '1'),
  ('backend', 'ghidra'),
  ('backend_version', '12.1.4'),
  ('analysis_options', '{}'),
  ('patchlens_version', '0.1.0'),
  ('created_at', '2000-01-01T00:00:00Z');

INSERT INTO program (sha256, file_name, file_size, format, arch, bits, endian, image_base, compiler, symbol_source, debug_id, version_info) VALUES
  ('31d185c2764f846c5a2a57d4fac9ae7fdddb2550651068675d079d8f4fcfce8f', 'integer-overflow-check-new.so', 19184, 'elf', 'x86_64', 64, 'le', 1048576, 'unknown', 'dwarf', '4add7c8d6a59af6eade935e33996a08b371d9c8b', NULL);

INSERT INTO function (id, entry_rva, name, name_source, demangled, size, n_blocks, n_insns, flags) VALUES
  (1, 4464, 'RtlULongAdd', 'dwarf', NULL, 15, 3, 7, 0),
  (2, 4480, 'patchlens_case', 'dwarf', NULL, 46, 3, 14, 64);

INSERT INTO function_chunk (function_id, start_rva, end_rva) VALUES
  (1, 4464, 4479),
  (2, 4480, 4526);

INSERT INTO block (id, function_id, start_rva, end_rva, n_insns, flags) VALUES
  (1, 1, 4464, 4468, 2, 1),
  (2, 1, 4468, 4473, 3, 2),
  (3, 1, 4473, 4479, 2, 2),
  (4, 2, 4480, 4516, 11, 1),
  (5, 2, 4516, 4521, 1, 0),
  (6, 2, 4521, 4526, 2, 2);

INSERT INTO insn (block_id, idx, rva, bytes, mnemonic, operands, norm) VALUES
  (1, 0, 4464, X'01f7', 'ADD', 'EDI, ESI', 'add edi esi'),
  (1, 1, 4466, X'7205', 'JC', '0x00101179', 'jc bb:2'),
  (2, 0, 4468, X'893a', 'MOV', 'dword ptr [RDX], EDI', 'mov dwordptr[ rdx ] edi'),
  (2, 1, 4470, X'31c0', 'XOR', 'EAX, EAX', 'xor eax eax'),
  (2, 2, 4472, X'c3', 'RET', '', 'ret'),
  (3, 0, 4473, X'b8eaffffff', 'MOV', 'EAX, 0xffffffea', 'mov rax imm'),
  (3, 1, 4478, X'c3', 'RET', '', 'ret'),
  (4, 0, 4480, X'89fe', 'MOV', 'ESI, EDI', 'mov esi edi'),
  (4, 1, 4482, X'4883ec10', 'SUB', 'RSP, 0x10', 'sub rsp 0x10'),
  (4, 2, 4486, X'c1ee08', 'SHR', 'ESI, 0x8', 'shr esi 0x8'),
  (4, 3, 4489, X'488d54240c', 'LEA', 'RDX, [RSP + 0xc]', 'lea rdx var0'),
  (4, 4, 4494, X'83e60f', 'AND', 'ESI, 0xf', 'and esi 0xf'),
  (4, 5, 4497, X'83c601', 'ADD', 'ESI, 0x1', 'add esi 0x1'),
  (4, 6, 4500, X'e8d7ffffff', 'CALL', '0x00101170', 'call fn:1'),
  (4, 7, 4505, X'89c2', 'MOV', 'EDX, EAX', 'mov edx eax'),
  (4, 8, 4507, X'b8eaffffff', 'MOV', 'EAX, 0xffffffea', 'mov rax imm'),
  (4, 9, 4512, X'85d2', 'TEST', 'EDX, EDX', 'test edx edx'),
  (4, 10, 4514, X'7505', 'JNZ', '0x001011a9', 'jnz bb:2'),
  (5, 0, 4516, X'0fb644240c', 'MOVZX', 'EAX, byte ptr [RSP + 0xc]', 'movzx eax var0'),
  (6, 0, 4521, X'4883c410', 'ADD', 'RSP, 0x10', 'add rsp 0x10'),
  (6, 1, 4525, X'c3', 'RET', '', 'ret');

INSERT INTO edge (src_block, dst_block, kind, case_idx) VALUES
  (1, 2, 'false', -1),
  (1, 3, 'true', -1),
  (4, 5, 'false', -1),
  (4, 6, 'true', -1),
  (5, 6, 'fallthrough', -1);

INSERT INTO call (caller_id, site_index, site_rva, callee_id, callee_ext, kind) VALUES
  (2, 0, 4500, 1, NULL, 'direct');

INSERT INTO ref (function_id, block_id, insn_rva, kind, value) VALUES
  (1, 3, 4473, 'const', '0xffffffea'),
  (2, 4, 4482, 'const', '0x10'),
  (2, 4, 4486, 'const', '0x8'),
  (2, 4, 4494, 'const', '0xf'),
  (2, 4, 4497, 'const', '0x1'),
  (2, 4, 4507, 'const', '0xffffffea'),
  (2, 6, 4521, 'const', '0x10');

INSERT INTO ir_summary (function_id, ir_kind, op_hist) VALUES
  (1, 'pcode', '{"CBRANCH":1,"COPY":4,"INT_ADD":3,"INT_AND":4,"INT_CARRY":1,"INT_EQUAL":4,"INT_SCARRY":1,"INT_SLESS":2,"INT_XOR":1,"INT_ZEXT":2,"LOAD":2,"POPCOUNT":2,"RETURN":2,"STORE":1}'),
  (2, 'pcode', '{"BOOL_NEGATE":6,"CALL":1,"CBRANCH":1,"COPY":13,"INT_ADD":5,"INT_AND":22,"INT_CARRY":2,"INT_EQUAL":14,"INT_LESS":1,"INT_MULT":4,"INT_NOTEQUAL":2,"INT_OR":5,"INT_RIGHT":2,"INT_SBORROW":1,"INT_SCARRY":2,"INT_SLESS":7,"INT_SUB":3,"INT_ZEXT":7,"LOAD":2,"POPCOUNT":6,"RETURN":1,"STORE":1}');
