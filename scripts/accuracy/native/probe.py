"""Execute selected Emuera source methods with minimal stubs and emit JSON."""

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path


def block(source: str, start: str) -> str:
    at = source.index(start)
    opening = source.index("{", at)
    depth = 0
    for index in range(opening, len(source)):
        if source[index] == "{":
            depth += 1
        elif source[index] == "}":
            depth -= 1
            if depth == 0:
                return source[at : index + 1]
    raise ValueError(f"unclosed source block {start!r}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--runtime", type=Path, required=True, help="Emuera Runtime/Script/Statements directory"
    )
    args = parser.parse_args()
    operator = args.runtime / "Expression/OperatorMethod.cs"
    variable = args.runtime / "Variable/VariableToken.cs"
    op_source = operator.read_text(encoding="utf-8-sig")
    var_source = variable.read_text(encoding="utf-8-sig")
    division = block(op_source, "private sealed class DivIntInt").replace(
        "private sealed class", "sealed class", 1
    )
    modulo = block(op_source, "private sealed class ModIntInt").replace(
        "private sealed class", "sealed class", 1
    )
    user_token = block(var_source, "internal abstract class UserDefinedVariableToken")
    bounds = block(
        user_token, "public override void CheckElement(long[] arguments, bool[] doCheck)"
    ).replace("public override void", "public void", 1)
    program = PROGRAM.replace("/*DIV*/", division).replace("/*MOD*/", modulo).replace("/*BOUNDS*/", bounds)
    versions = {path.name: hashlib.sha256(path.read_bytes()).hexdigest() for path in (operator, variable)}
    with tempfile.TemporaryDirectory(prefix="eracheck-native-") as tmp:
        root = Path(tmp)
        (root / "Program.cs").write_text(program)
        env = dict(
            os.environ,
            DOTNET_CLI_HOME=str(root),
            DOTNET_SKIP_FIRST_TIME_EXPERIENCE="1",
            DOTNET_NOLOGO="1",
            DOTNET_CLI_TELEMETRY_OPTOUT="1",
        )
        executable = shutil.which("dotnet")
        if executable is None:
            raise RuntimeError("dotnet was not found in PATH")
        dotnet = Path(executable).resolve()
        version = subprocess.check_output([str(dotnet), "--version"], env=env, text=True).strip()
        compiler = dotnet.parent / "sdk" / version / "Roslyn/bincore/csc.dll"
        refs = dotnet.parent / "packs/Microsoft.NETCore.App.Ref"
        available = [
            p for p in refs.iterdir() if p.is_dir() and p.name.split(".")[0] == version.split(".")[0]
        ]
        if not available:
            raise RuntimeError(f"no reference pack for SDK {version}")
        pack = max(available, key=lambda p: tuple(int(x) for x in p.name.split(".")))
        references = sorted((pack / f"ref/net{version.split('.')[0]}.0").glob("*.dll"))
        if not compiler.is_file() or not references:
            raise RuntimeError("C# compiler or .NET reference assemblies are unavailable")
        command = [
            str(dotnet),
            str(compiler),
            "-nologo",
            "-noconfig",
            "-nostdlib+",
            "-target:exe",
            f"-out:{root / 'probe.dll'}",
        ]
        command.extend(f"-r:{reference}" for reference in references)
        compiled = subprocess.run(
            [*command, str(root / "Program.cs")],
            check=False,
            env=env,
            cwd=root,
            capture_output=True,
            text=True,
        )
        if compiled.returncode:
            raise RuntimeError(f"C# compiler failed: {compiled.stdout}{compiled.stderr}")
        (root / "probe.runtimeconfig.json").write_text(
            json.dumps(
                {
                    "runtimeOptions": {
                        "tfm": f"net{version.split('.')[0]}.0",
                        "framework": {"name": "Microsoft.NETCore.App", "version": pack.name},
                    }
                }
            )
        )
        result = subprocess.run(
            [str(dotnet), str(root / "probe.dll")],
            env=env,
            cwd=root,
            check=True,
            capture_output=True,
            text=True,
        )
    print(
        json.dumps(
            {"source_sha256": versions, "cases": json.loads(result.stdout)}, ensure_ascii=False, indent=2
        )
    )


PROGRAM = r"""using System;
using System.Collections.Generic;
using System.Text.Json;

sealed class ExpressionMediator { }
sealed class CodeEE(string message) : Exception(message) { }
static class trerror {
    public static Message DivideByZero = new("division"), OoRVarArg = new("bounds {0} {1} {2}");
    public sealed class Message(string text) { public string Text => text; }
}
abstract class AExpression {
    public abstract long GetIntValue(ExpressionMediator context);
}
sealed class IntExpression(long value) : AExpression {
    public override long GetIntValue(ExpressionMediator context) => value;
}
abstract class OperatorMethod {
    public bool CanRestructure;
    public Type ReturnType;
    public abstract long GetIntValue(ExpressionMediator context, List<AExpression> arguments);
}
/*DIV*/
/*MOD*/
sealed class ArrayCheck(int[] dimensions) {
    readonly int[] sizes = dimensions;
    readonly string varName = "USER_A";
    /*BOUNDS*/
}
static class Entry {
    static object Numeric(string operation, long left, long right) {
        OperatorMethod method = operation == "divide" ? new DivIntInt() : new ModIntInt();
        try {
            long value = method.GetIntValue(new ExpressionMediator(), [new IntExpression(left), new IntExpression(right)]);
            return new { kind = "numeric", operation, left, right, fault = "", value = (long?)value };
        } catch (CodeEE) {
            return new { kind = "numeric", operation, left, right, fault = "division", value = (long?)null };
        } catch (OverflowException) {
            return new { kind = "numeric", operation, left, right, fault = "overflow", value = (long?)null };
        }
    }
    static object Bounds(long i, long j) {
        int[] dimensions = [2, 3];
        try {
            new ArrayCheck(dimensions).CheckElement([i, j], [true, true]);
            return new { kind = "array", dimensions, indices = new long[] { i, j }, fault = "" };
        } catch (CodeEE) {
            return new { kind = "array", dimensions, indices = new long[] { i, j }, fault = "bounds" };
        }
    }
    static void Main() {
        var rows = new List<object>();
        foreach (var operation in new[] { "divide", "modulo" })
            foreach (long left in new long[] { -3, 0, 3, long.MinValue })
                foreach (long right in new long[] { -1, 0, 1, 2 })
                    rows.Add(Numeric(operation, left, right));
        foreach (long i in new long[] { -1, 0, 1, 2 })
            foreach (long j in new long[] { -1, 0, 2, 3 })
                rows.Add(Bounds(i, j));
        Console.WriteLine(JsonSerializer.Serialize(rows));
    }
}
"""


if __name__ == "__main__":
    main()
