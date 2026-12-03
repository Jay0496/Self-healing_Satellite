"""Static boundary for the fixed, adapter-only recovery entrypoint."""

from __future__ import annotations

import ast

MAX_RECOVERY_SOURCE_BYTES = 256_000
_ADAPTER_METHODS = frozenset({"read_sensor", "read_register", "write_register"})
_SAFE_BUILTIN_CALLS = frozenset({"abs", "bool", "float", "int", "len", "max", "min", "round"})
_FORBIDDEN_NODES = (
    ast.AsyncFunctionDef,
    ast.AsyncFor,
    ast.AsyncWith,
    ast.Await,
    ast.ClassDef,
    ast.Delete,
    ast.For,
    ast.GeneratorExp,
    ast.Global,
    ast.Import,
    ast.ImportFrom,
    ast.Lambda,
    ast.ListComp,
    ast.Nonlocal,
    ast.SetComp,
    ast.Try,
    ast.While,
    ast.With,
    ast.Yield,
    ast.YieldFrom,
)


class RecoverySourceError(ValueError):
    """Recovery source violates the restricted entrypoint contract."""


def validate_recovery_source(source: bytes, *, maximum_bytes: int = MAX_RECOVERY_SOURCE_BYTES) -> None:
    """Require one pure top-level entrypoint with only adapter/builtin calls.

    Candidate source is still executed only by the disposable sensor sandbox
    before human approval. This static boundary prevents top-level code,
    imports, filesystem/network helpers, and dynamic execution from becoming
    part of an approved recovery package.
    """
    if not isinstance(source, bytes) or not source or len(source) > maximum_bytes:
        raise RecoverySourceError("recovery source is empty or exceeds the size limit")
    try:
        module = ast.parse(source, filename="recover.py")
    except (SyntaxError, ValueError, UnicodeDecodeError) as exc:
        raise RecoverySourceError("recovery source is not valid Python") from exc
    if (
        len(module.body) != 1
        or not isinstance(module.body[0], ast.FunctionDef)
        or module.body[0].name != "recover"
    ):
        raise RecoverySourceError("module must contain only one synchronous recover function")

    function = module.body[0]
    arguments = function.args
    if (
        [argument.arg for argument in arguments.args] != ["context", "sensor_adapter"]
        or any(argument.annotation is not None for argument in arguments.args)
        or arguments.posonlyargs
        or arguments.vararg is not None
        or arguments.kwonlyargs
        or arguments.kwarg is not None
        or arguments.defaults
        or arguments.kw_defaults
        or function.decorator_list
        or function.returns is not None
    ):
        raise RecoverySourceError(
            "recover must have exactly unannotated context and sensor_adapter parameters"
        )

    for node in ast.walk(module):
        if isinstance(node, _FORBIDDEN_NODES):
            raise RecoverySourceError(f"recovery source contains forbidden {type(node).__name__}")
        if isinstance(node, ast.Name) and node.id.startswith("__"):
            raise RecoverySourceError("dunder names are not allowed in recovery source")
        if isinstance(node, ast.Attribute):
            if (
                not isinstance(node.value, ast.Name)
                or node.value.id != "sensor_adapter"
                or node.attr not in _ADAPTER_METHODS
            ):
                raise RecoverySourceError("only fixed sensor_adapter methods may be accessed")
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name):
                if node.func.id not in _SAFE_BUILTIN_CALLS:
                    raise RecoverySourceError("recovery source calls a non-allowlisted function")
            elif not (
                isinstance(node.func, ast.Attribute)
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id == "sensor_adapter"
                and node.func.attr in _ADAPTER_METHODS
            ):
                raise RecoverySourceError("recovery source call is outside the adapter contract")
