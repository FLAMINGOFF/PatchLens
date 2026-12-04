"""Extract address-independent operands from Ghidra instruction metadata."""

from typing import Any

Operand = tuple[str, int, str]

_STACK_BASES = {"sp", "wsp", "rsp", "esp"}
_PC_RELATIVE = {"adr", "adrp"}


def _immediate(scalar: Any) -> Operand:
    value = int(scalar.getValue())
    if value < 0 and not scalar.isSigned():
        # Java long also carries unsigned 64-bit scalars. A negative bit
        # pattern here denotes a value beyond the immediate retention limit.
        value = 0x10000
    return "immediate", value, ""


def _stack_operand(
    instruction: Any, index: int, refs: list[Any], raw: str, stack_hint: int | None
) -> list[Operand] | None:
    if "[" not in raw:
        return None
    objects = list(instruction.getOpObjects(index))
    post_indexed = raw.rpartition("]")[2].lstrip().startswith(",")
    scalars = [obj for obj in objects if hasattr(obj, "getSignedValue")]
    if post_indexed and len(scalars) != 1:
        return None

    stack_ref = next((ref for ref in refs if ref.isStackReference()), None)
    if stack_ref is not None:
        offset = int(stack_ref.getStackOffset())
    elif stack_hint is not None:
        offset = stack_hint
    else:
        offset_value = _stack_displacement(objects, scalars, post_indexed)
        if offset_value is None:
            return None
        offset = offset_value

    result: list[Operand] = [("stack", offset, "")]
    if post_indexed:
        result.extend([("text", 0, ","), _immediate(scalars[0])])
    elif raw.rstrip().endswith("!"):
        result.append(("text", 0, "!"))
    return result


def _stack_displacement(
    objects: list[Any], scalars: list[Any], post_indexed: bool
) -> int | None:
    registers = [
        str(obj.getName()).lower() for obj in objects if hasattr(obj, "getBaseRegister")
    ]
    if len(registers) == 1 and registers[0] in _STACK_BASES and len(scalars) <= 1:
        # A post-index operand addresses the old base before updating it.
        return int(scalars[0].getSignedValue()) if scalars and not post_indexed else 0
    return None


def _import(reference: Any) -> Operand:
    return "import", 0, f"{reference.getLibraryName()}!{reference.getLabel()}"


def _data(address: Any, base: Any, listing: Any, symbols: Any) -> Operand:
    if address.getAddressSpace() != base.getAddressSpace():
        return "global", 0, ""
    data = listing.getDefinedDataContaining(address)
    if data is not None and data.hasStringValue():
        value = data.getValue()
        if value is not None:
            return "string", 0, str(value)
    symbol = symbols.getPrimarySymbol(address)
    if symbol is not None and str(symbol.getSource()).lower() in {
        "imported",
        "user_defined",
        "user defined",
    }:
        return "global", 0, str(symbol.getName())
    return "global", 0, ""


def _target(
    address: Any, function_ids: dict[Any, int], block_indices: dict[Any, int]
) -> Operand:
    if address in block_indices:
        return "block", block_indices[address], ""
    if address in function_ids:
        return "function", function_ids[address], ""
    return "target", 0, ""


def _parts(
    instruction: Any, index: int, raw: str, base: Any, listing: Any, symbols: Any
) -> list[Operand]:
    pieces = instruction.getDefaultOperandRepresentationList(index)
    if not pieces:
        return [("text", 0, raw)]
    result: list[Operand] = []
    text = ""
    for piece in pieces:
        if hasattr(piece, "getBaseRegister"):
            operand: Operand = ("register", 0, str(piece.getName()))
        elif hasattr(piece, "getSignedValue"):
            operand = _immediate(piece)
        elif hasattr(piece, "getAddressSpace"):
            operand = _data(piece, base, listing, symbols)
        else:
            text += str(piece)
            continue
        if text.strip():
            result.append(("text", 0, text))
        result.append(operand)
        text = ""
    if text.strip():
        result.append(("text", 0, text))
    return result


def operands_for(
    instruction: Any,
    *,
    call: tuple[int | None, str | None] | None,
    base: Any,
    function_ids: dict[Any, int],
    block_indices: dict[Any, int],
    listing: Any,
    symbols: Any,
) -> list[Operand]:
    """Keep operand structure and replace resolved references by symbolic operands."""
    result: list[Operand] = []
    count = instruction.getNumOperands()
    mnemonic = str(instruction.getMnemonicString()).lower()
    flow = instruction.getFlowType()
    is_control = flow.isCall() or flow.isJump()
    representations = [
        str(instruction.getDefaultOperandRepresentation(index))
        for index in range(count)
    ]
    references_by_operand = [
        list(instruction.getOperandReferences(index)) for index in range(count)
    ]
    stack_hint = None
    if sum("[" in raw for raw in representations) == 1:
        # Ghidra can annotate a loaded destination rather than the memory operand.
        offsets = {
            int(ref.getStackOffset())
            for operand_refs in references_by_operand
            for ref in operand_refs
            if ref.isStackReference()
        }
        if len(offsets) == 1:
            stack_hint = offsets.pop()
    for index, (raw, refs) in enumerate(
        zip(representations, references_by_operand, strict=True)
    ):
        stack = _stack_operand(instruction, index, refs, raw, stack_hint)
        if stack is not None:
            result.extend(stack)
            continue

        branches = [ref for ref in refs if ref.getReferenceType().isFlow()]
        address = instruction.getAddress(index)
        direct_target = is_control and not flow.isComputed() and address is not None
        if call is not None and (count == 1 or branches or direct_target):
            callee, external = call
            if external is not None:
                result.append(("import", 0, external))
                continue
            if callee is not None:
                result.append(("function", callee, ""))
                continue
        if len(branches) == 1:
            branch = branches[0]
            result.append(
                _import(branch)
                if branch.isExternalReference()
                else _target(branch.getToAddress(), function_ids, block_indices)
            )
            continue
        if direct_target:
            result.append(_target(address, function_ids, block_indices))
            continue

        register = instruction.getRegister(index)
        if register is not None:
            result.append(("register", 0, str(register.getName())))
            continue

        references = [
            ref
            for ref in refs
            if ref.getReferenceType().isData()
            and (ref.isExternalReference() or ref.isMemoryReference())
        ]
        if len(references) == 1:
            reference = references[0]
            result.append(
                _import(reference)
                if reference.isExternalReference()
                else _data(reference.getToAddress(), base, listing, symbols)
            )
            continue

        scalar = instruction.getScalar(index)
        if scalar is not None:
            if mnemonic in _PC_RELATIVE:
                # Ghidra already resolves the PC-relative scalar to a virtual address.
                address = base.getNewAddress(int(scalar.getValue()))
                result.append(_data(address, base, listing, symbols))
            else:
                result.append(_immediate(scalar))
        else:
            result.extend(_parts(instruction, index, raw, base, listing, symbols))
    return result
