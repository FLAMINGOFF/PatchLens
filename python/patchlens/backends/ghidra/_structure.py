"""Project Ghidra's structural analysis into the PLX v1 tables."""

import json
import sqlite3
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from patchlens import _core
from patchlens.backends.ghidra._operands import Operand, operands_for


def _pe_version_info(read_property: Callable[[str], object]) -> str | None:
    fields = {}
    for name in ("FileVersion", "ProductVersion"):
        raw = read_property(name)
        value = str(raw).strip(" \t\r\n\x00") if raw is not None else ""
        if 0 < len(value.encode("utf-8")) <= 256:
            fields[name] = value
    if not fields:
        return None
    return json.dumps(
        {"format": "pe_resource_versions/v1", "fields": fields},
        sort_keys=True,
        separators=(",", ":"),
    )


@dataclass
class Block:
    id: int
    start: int
    end: int
    instructions: list[Any]


@dataclass(frozen=True)
class Call:
    kind: str
    callee_id: int | None = None
    external: str | None = None


class Structure:
    """Write function-local data while keeping a shared index of instruction targets."""

    def __init__(self, program: Any) -> None:
        from ghidra.app.util.bin.format.dwarf.external import (  # type: ignore[import-not-found]
            ExternalDebugInfo,
        )
        from ghidra.app.util.pdb import PdbProgramAttributes  # type: ignore[import-not-found]
        from ghidra.program.model.address import AddressSet  # type: ignore[import-not-found]
        from ghidra.program.model.block import BasicBlockModel  # type: ignore[import-not-found]
        from ghidra.program.model.symbol import SourceType  # type: ignore[import-not-found]
        from ghidra.util.task import TaskMonitor  # type: ignore[import-not-found]

        self.program = program
        self.base = program.getImageBase()
        self.listing = program.getListing()
        self.manager = program.getFunctionManager()
        self.symbols = program.getSymbolTable()
        self.bookmarks = program.getBookmarkManager()
        self.address_set = AddressSet
        self.block_model = BasicBlockModel(program)
        self.monitor = TaskMonitor.DUMMY
        self.imported_source = SourceType.IMPORTED
        self.pdb = PdbProgramAttributes(program)
        self.elf_debug = ExternalDebugInfo.fromProgram(program)
        self.info = program.getOptions(program.PROGRAM_INFO)
        self.functions = sorted(
            self.manager.getFunctions(True),
            key=lambda item: self.rva(item.getEntryPoint()),
        )
        self.function_ids = {
            function.getEntryPoint(): index
            for index, function in enumerate(self.functions, start=1)
        }

    def rva(self, address: Any) -> int:
        return int(address.subtract(self.base))

    def write_program(
        self, connection: sqlite3.Connection, binary: Path, digest: str
    ) -> None:
        label = str(self.program.getExecutableFormat()).lower()
        format_name = (
            "pe"
            if "portable executable" in label
            else "elf"
            if "elf" in label
            else "macho"
            if "mach-o" in label
            else "raw"
        )
        language = self.program.getLanguage()
        bits = int(language.getLanguageDescription().getSize())
        processor = str(language.getProcessor()).lower()
        arch = "x86_64" if processor == "x86" and bits == 64 else processor
        debug_id = None
        if self.pdb.isPdbLoaded():
            source = "pdb"
            guid = self.pdb.getPdbGuid()
            if guid is not None:
                debug_id = f"{guid}:{self.pdb.getPdbAgeAsInt()}"
        elif self.info.getBoolean("DWARF Loaded", False):
            source = "dwarf"
        elif any(
            self.symbols.isExternalEntryPoint(f.getEntryPoint()) for f in self.functions
        ):
            source = "exports"
        else:
            source = "none"
        if (
            format_name == "elf"
            and self.elf_debug is not None
            and self.elf_debug.hasBuildId()
        ):
            debug_id = str(self.elf_debug.getBuildId()).lower()
        self.symbol_source = source
        compiler = self.program.getCompiler()
        version_info = None
        if format_name == "pe":
            from ghidra.app.util.bin.format.pe import (  # type: ignore[import-not-found]
                ResourceDataDirectory,
            )

            version_info = _pe_version_info(
                lambda name: self.info.getString(
                    ResourceDataDirectory.getPeResourceProperty(name), None
                )
            )
        connection.execute(
            """INSERT INTO program (
                   sha256, file_name, file_size, format, arch, bits, endian,
                   image_base, compiler, symbol_source, debug_id, version_info
               ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                digest,
                binary.name,
                binary.stat().st_size,
                format_name,
                arch,
                bits,
                "be" if language.isBigEndian() else "le",
                int(self.base.getOffset()),
                str(compiler) if compiler else None,
                source,
                debug_id,
                version_info,
            ),
        )

    def write_functions(self, connection: sqlite3.Connection) -> None:
        # Calls may point to functions that are inserted later in address order.
        connection.execute("PRAGMA defer_foreign_keys = ON")
        next_block_id = 1
        for function_id, function in enumerate(self.functions, start=1):
            body = function.getBody()
            chunks = [
                (self.rva(span.getMinAddress()), self.rva(span.getMaxAddress()) + 1)
                for span in body.getAddressRanges()
            ]
            blocks = self._blocks(body, next_block_id)
            self._write_function(connection, function, function_id, chunks, blocks)
            next_block_id += len(blocks)

    def _blocks(self, body: Any, first_id: int) -> list[Block]:
        spans: list[tuple[int, int, list[Any]]] = []
        recovered = self.block_model.getCodeBlocksContaining(body, self.monitor)
        while recovered.hasNext():
            # Ghidra's block model is program-wide. Clip it to each function chunk.
            for span in body.intersect(recovered.next()).getAddressRanges():
                addresses = self.address_set(span.getMinAddress(), span.getMaxAddress())
                # The listing iterator limits instruction starts, not full byte ranges.
                instructions = [
                    instruction
                    for instruction in self.listing.getInstructions(addresses, True)
                    if addresses.contains(
                        instruction.getMinAddress(), instruction.getMaxAddress()
                    )
                ]
                if instructions:
                    spans.append(
                        (
                            self.rva(instructions[0].getAddress()),
                            self.rva(instructions[-1].getMaxAddress()) + 1,
                            instructions,
                        )
                    )
        return [
            Block(block_id, start, end, instructions)
            for block_id, (start, end, instructions) in enumerate(
                sorted(spans, key=lambda span: span[0]), start=first_id
            )
        ]

    def _write_function(
        self,
        connection: sqlite3.Connection,
        function: Any,
        function_id: int,
        chunks: list[tuple[int, int]],
        blocks: list[Block],
    ) -> None:
        entry = function.getEntryPoint()
        name = str(function.getName())
        exported = bool(self.symbols.isExternalEntryPoint(entry))
        thunk_target = function.getThunkedFunction(True) if function.isThunk() else None
        import_stub = thunk_target is not None and thunk_target.isExternal()
        identified = (
            self.bookmarks.getBookmark(entry, "Analysis", "Function ID Analyzer")
            is not None
        )
        incomplete_cfg = (
            any(self._unresolved_jump(block.instructions[-1]) for block in blocks)
            and not import_stub
        )
        flags = (
            int(function.isThunk())
            | (2 if identified else 0)
            | (4 if import_stub else 0)
            | (8 if function.hasNoReturn() else 0)
            | (16 if incomplete_cfg else 0)
            | (32 if len(chunks) > 1 else 0)
            | (64 if exported else 0)
            | (128 if exported and name in {"entry", "_start"} else 0)
        )
        if import_stub:
            source = "import"
        elif (
            self.symbol_source in {"pdb", "dwarf"}
            and function.getSymbol().getSource() == self.imported_source
        ):
            source = self.symbol_source
        elif exported:
            source = "export"
        elif identified:
            source = "fid"
        else:
            source = "inferred"

        entry_rva = self.rva(entry)
        connection.execute(
            """INSERT INTO function (
                   id, entry_rva, name, name_source, size, n_blocks, n_insns, flags
               ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                function_id,
                entry_rva,
                name,
                source,
                sum(end - start for start, end in chunks),
                len(blocks),
                sum(len(block.instructions) for block in blocks),
                flags,
            ),
        )
        connection.executemany(
            "INSERT INTO function_chunk (function_id, start_rva, end_rva) VALUES (?, ?, ?)",
            ((function_id, start, end) for start, end in chunks),
        )

        by_address = {block.instructions[0].getAddress(): block.id for block in blocks}
        edges = sorted(
            {edge for block in blocks for edge in self._edges(block, by_address)}
        )
        switch_targets = {dst for _, dst, kind, _ in edges if kind == "switch"}
        instruction_data, stack_slots = self._scan_operands(function_id, blocks)
        site_index = 0
        pcode: Counter[str] = Counter()
        for block in blocks:
            last = block.instructions[-1]
            last_flow = last.getFlowType()
            returns = (
                last_flow.isTerminal()
                and not last_flow.isCall()
                and any(
                    str(operation.getMnemonic()) == "RETURN"
                    for operation in last.getPcode()
                )
            )
            block_flags = (
                (1 if block.start == entry_rva else 0)
                | (2 if returns else 0)
                | (4 if block.id in switch_targets else 0)
                | (8 if last_flow.isCall() and last.getFallThrough() is None else 0)
            )
            connection.execute(
                """INSERT INTO block (id, function_id, start_rva, end_rva, n_insns, flags)
                   VALUES (?, ?, ?, ?, ?, ?)""",
                (
                    block.id,
                    function_id,
                    block.start,
                    block.end,
                    len(block.instructions),
                    block_flags,
                ),
            )
            for index, instruction in enumerate(block.instructions):
                rva = self.rva(instruction.getAddress())
                call, operands = instruction_data[instruction.getAddress()]
                self._write_instruction(
                    connection,
                    function_id,
                    block.id,
                    index,
                    instruction,
                    call,
                    _core.normalize_insn(
                        str(instruction.getMnemonicString()), operands, stack_slots
                    ),
                )
                pcode.update(
                    str(operation.getMnemonic()) for operation in instruction.getPcode()
                )
                if call is not None:
                    connection.execute(
                        """INSERT INTO call (
                               caller_id, site_index, site_rva, callee_id, callee_ext, kind
                           ) VALUES (?, ?, ?, ?, ?, ?)""",
                        (
                            function_id,
                            site_index,
                            rva,
                            call.callee_id,
                            call.external,
                            call.kind,
                        ),
                    )
                    site_index += 1
        connection.executemany(
            "INSERT INTO edge (src_block, dst_block, kind, case_idx) VALUES (?, ?, ?, ?)",
            edges,
        )
        connection.execute(
            "INSERT INTO ir_summary (function_id, ir_kind, op_hist) VALUES (?, 'pcode', ?)",
            (function_id, json.dumps(pcode, sort_keys=True, separators=(",", ":"))),
        )

    def _scan_operands(
        self, function_id: int, blocks: list[Block]
    ) -> tuple[dict[Any, tuple[Call | None, list[Operand]]], list[int]]:
        block_indices = {
            block.instructions[0].getAddress(): index
            for index, block in enumerate(blocks)
        }
        instructions: dict[Any, tuple[Call | None, list[Operand]]] = {}
        offsets: set[int] = set()
        for block in blocks:
            for instruction in block.instructions:
                call = self._call(function_id, instruction)
                operands = operands_for(
                    instruction,
                    call=(call.callee_id, call.external) if call else None,
                    base=self.base,
                    function_ids=self.function_ids,
                    block_indices=block_indices,
                    listing=self.listing,
                    symbols=self.symbols,
                )
                offsets.update(
                    number for kind, number, _ in operands if kind == "stack"
                )
                instructions[instruction.getAddress()] = (call, operands)
        return instructions, sorted(offsets)

    @staticmethod
    def _unresolved_jump(instruction: Any) -> bool:
        flow = instruction.getFlowType()
        return bool(flow.isJump() and flow.isComputed() and not instruction.getFlows())

    def _edges(
        self, block: Block, by_address: dict[Any, int]
    ) -> list[tuple[int, int, str, int]]:
        last = block.instructions[-1]
        flow = last.getFlowType()
        fallthrough = by_address.get(last.getFallThrough())
        edges = []
        if fallthrough is not None:
            edges.append(
                (
                    block.id,
                    fallthrough,
                    "false" if flow.isConditional() else "fallthrough",
                    -1,
                )
            )
        if flow.isJump():
            targets = {
                target: by_address[target]
                for target in last.getFlows()
                if target in by_address
            }
            if flow.isComputed():
                edges.extend(
                    (block.id, destination, "switch", index)
                    for index, destination in enumerate(
                        self._switch_destinations(last, targets)
                    )
                )
            else:
                kind = "true" if flow.isConditional() else "jump"
                edges.extend(
                    (block.id, destination, kind, -1)
                    for destination in targets.values()
                )
        return edges

    def _switch_destinations(
        self, instruction: Any, targets: dict[Any, int]
    ) -> list[int]:
        # getFlows() exposes a set. Order recovered case labels first, then
        # fall back to destination address where Ghidra has no labels.
        namespace = f"switchD_{instruction.getAddress()}"
        labeled: list[tuple[int, int]] = []
        unlabeled = []
        for target, destination in targets.items():
            cases = []
            for symbol in self.symbols.getSymbols(target):
                name = str(symbol.getName())
                if (
                    name.startswith("caseD_")
                    and str(symbol.getParentNamespace().getName()) == namespace
                ):
                    try:
                        cases.append(int(name[6:], 16))
                    except ValueError:
                        continue
            if cases:
                labeled.extend((value, destination) for value in cases)
            else:
                unlabeled.append(destination)
        return [destination for _, destination in sorted(labeled)] + sorted(unlabeled)

    def _call(self, caller: int, instruction: Any) -> Call | None:
        flow = instruction.getFlowType()
        if not flow.isCall() and (not flow.isJump() or flow.isConditional()):
            return None
        external = sorted(
            {
                self._external_name(ref)
                for ref in instruction.getReferencesFrom()
                if ref.isExternalReference()
                and (ref.getReferenceType().isCall() or ref.getReferenceType().isJump())
            }
        )
        if len(external) == 1:
            return Call("import", external=external[0])
        targets = list(instruction.getFlows())
        if len(targets) != 1:
            kind = "indirect" if flow.isComputed() or targets else "direct"
            return Call(kind) if flow.isCall() else None
        target = self.manager.getFunctionAt(targets[0])
        if target is not None and target.isThunk():
            external_function = target.getThunkedFunction(True)
            if external_function is not None and external_function.isExternal():
                location = external_function.getExternalLocation()
                return Call(
                    "import",
                    external=f"{location.getLibraryName()}!{location.getLabel()}",
                )
        callee_id = self.function_ids.get(targets[0])
        if flow.isCall():
            return Call("indirect" if flow.isComputed() else "direct", callee_id)
        return (
            Call("tail", callee_id)
            if callee_id is not None and callee_id != caller
            else None
        )

    @staticmethod
    def _external_name(reference: Any) -> str:
        return f"{reference.getLibraryName()}!{reference.getLabel()}"

    def _write_instruction(
        self,
        connection: sqlite3.Connection,
        function_id: int,
        block_id: int,
        index: int,
        instruction: Any,
        call: Call | None,
        normalized: str,
    ) -> None:
        rva = self.rva(instruction.getAddress())
        count = instruction.getNumOperands()
        mnemonic = str(instruction.getMnemonicString())
        operands = [
            str(instruction.getDefaultOperandRepresentation(i)) for i in range(count)
        ]
        connection.execute(
            """INSERT INTO insn (block_id, idx, rva, bytes, mnemonic, operands, norm)
               VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (
                block_id,
                index,
                rva,
                bytes(instruction.getBytes()),
                mnemonic,
                ", ".join(operands),
                normalized,
            ),
        )
        references = set(self._data_refs(instruction))
        if call and call.external is not None:
            references.add(("import", call.external))
        for operand_index in range(count):
            scalar = instruction.getScalar(operand_index)
            if scalar is not None:
                references.add(("const", f"{int(scalar.getValue()):#x}"))
        connection.executemany(
            "INSERT INTO ref (function_id, block_id, insn_rva, kind, value) VALUES (?, ?, ?, ?, ?)",
            (
                (function_id, block_id, rva, kind, value)
                for kind, value in sorted(references)
            ),
        )

    def _data_refs(self, instruction: Any) -> list[tuple[str, str]]:
        references = []
        for reference in instruction.getReferencesFrom():
            if reference.isExternalReference():
                references.append(("import", self._external_name(reference)))
            elif reference.getReferenceType().isData():
                address = reference.getToAddress()
                if address.getAddressSpace() != self.base.getAddressSpace():
                    continue
                if address in self.function_ids:
                    references.append(("func_ptr", f"{self.rva(address):#x}"))
                    continue
                data = self.listing.getDefinedDataContaining(address)
                if data is not None and data.hasStringValue():
                    references.append(("string", str(data.getValue())))
                else:
                    symbol = self.symbols.getPrimarySymbol(address)
                    name = (
                        str(symbol.getName())
                        if symbol is not None
                        else f"{self.rva(address):#x}"
                    )
                    references.append(("global", name))
        return references
