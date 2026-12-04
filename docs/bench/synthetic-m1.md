# Benchmark comparison

Match F1 is averaged across all cases. Ranking metrics are averaged across patch cases. A dash marks an unavailable ranking metric. Seconds are the summed wall-clock time in the input reports.

## Summary

| Tool | Producer version | Cases | Patch cases | Match F1 | Top-1 | Top-5 | Top-25 | MRR | Seconds |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| PatchLens | 0.1.0 | 19 | 13 | 0.9979 | 0.9231 | 0.9231 | 0.9231 | 0.9231 | 387.008 |
| ghidriff | 0.1.0 | 19 | 13 | 0.9989 | 0.7692 | 0.7692 | 1.0000 | 0.7785 | 461.913 |
| BinDiff | 0.1.0 | 19 | 13 | 0.9968 | 0.7692 | 0.9231 | 1.0000 | 0.8492 | 208.722 |

## Results by case

| Case | Target | Symbols | Tool | Match F1 | Top-1 | Top-5 | Top-25 | MRR | Seconds |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| added-length-check | elf-x86_64-gcc | stripped | PatchLens | 1.0000 | 1 | 1 | 1 | 1.0000 | 25.598 |
| added-length-check | elf-x86_64-gcc | stripped | ghidriff | 1.0000 | 1 | 1 | 1 | 1.0000 | 26.441 |
| added-length-check | elf-x86_64-gcc | stripped | BinDiff | 1.0000 | 1 | 1 | 1 | 1.0000 | 12.211 |
| clear-after-release | elf-x86_64-gcc | stripped | PatchLens | 1.0000 | 1 | 1 | 1 | 1.0000 | 24.937 |
| clear-after-release | elf-x86_64-gcc | stripped | ghidriff | 1.0000 | 0 | 0 | 1 | 0.0400 | 22.408 |
| clear-after-release | elf-x86_64-gcc | stripped | BinDiff | 1.0000 | 1 | 1 | 1 | 1.0000 | 10.107 |
| compiler-options | elf-x86_64-gcc | stripped | PatchLens | 1.0000 | - | - | - | - | 22.213 |
| compiler-options | elf-x86_64-gcc | stripped | ghidriff | 1.0000 | - | - | - | - | 20.561 |
| compiler-options | elf-x86_64-gcc | stripped | BinDiff | 1.0000 | - | - | - | - | 11.278 |
| feature-flag | elf-x86_64-gcc | stripped | PatchLens | 1.0000 | 1 | 1 | 1 | 1.0000 | 18.083 |
| feature-flag | elf-x86_64-gcc | stripped | ghidriff | 1.0000 | 1 | 1 | 1 | 1.0000 | 23.837 |
| feature-flag | elf-x86_64-gcc | stripped | BinDiff | 0.9600 | 1 | 1 | 1 | 1.0000 | 10.111 |
| function-layout | elf-x86_64-gcc | stripped | PatchLens | 1.0000 | - | - | - | - | 24.199 |
| function-layout | elf-x86_64-gcc | stripped | ghidriff | 1.0000 | - | - | - | - | 22.105 |
| function-layout | elf-x86_64-gcc | stripped | BinDiff | 1.0000 | - | - | - | - | 10.164 |
| inlining | elf-x86_64-gcc | stripped | PatchLens | 1.0000 | - | - | - | - | 35.169 |
| inlining | elf-x86_64-gcc | stripped | ghidriff | 1.0000 | - | - | - | - | 24.318 |
| inlining | elf-x86_64-gcc | stripped | BinDiff | 1.0000 | - | - | - | - | 11.410 |
| integer-overflow-check | elf-x86_64-gcc | stripped | PatchLens | 1.0000 | 1 | 1 | 1 | 1.0000 | 29.906 |
| integer-overflow-check | elf-x86_64-gcc | stripped | ghidriff | 1.0000 | 1 | 1 | 1 | 1.0000 | 22.614 |
| integer-overflow-check | elf-x86_64-gcc | stripped | BinDiff | 1.0000 | 1 | 1 | 1 | 1.0000 | 9.308 |
| memory-initialization | elf-x86_64-gcc | stripped | PatchLens | 1.0000 | 1 | 1 | 1 | 1.0000 | 17.268 |
| memory-initialization | elf-x86_64-gcc | stripped | ghidriff | 1.0000 | 1 | 1 | 1 | 1.0000 | 29.649 |
| memory-initialization | elf-x86_64-gcc | stripped | BinDiff | 1.0000 | 1 | 1 | 1 | 1.0000 | 9.907 |
| null-check | elf-x86_64-gcc | stripped | PatchLens | 0.9804 | 1 | 1 | 1 | 1.0000 | 18.127 |
| null-check | elf-x86_64-gcc | stripped | ghidriff | 1.0000 | 1 | 1 | 1 | 1.0000 | 25.878 |
| null-check | elf-x86_64-gcc | stripped | BinDiff | 1.0000 | 0 | 1 | 1 | 0.5000 | 9.004 |
| path-validation | elf-x86_64-gcc | stripped | PatchLens | 1.0000 | 1 | 1 | 1 | 1.0000 | 17.431 |
| path-validation | elf-x86_64-gcc | stripped | ghidriff | 1.0000 | 1 | 1 | 1 | 1.0000 | 21.543 |
| path-validation | elf-x86_64-gcc | stripped | BinDiff | 1.0000 | 1 | 1 | 1 | 1.0000 | 10.715 |
| permission-check | elf-x86_64-gcc | stripped | PatchLens | 1.0000 | 1 | 1 | 1 | 1.0000 | 25.722 |
| permission-check | elf-x86_64-gcc | stripped | ghidriff | 1.0000 | 1 | 1 | 1 | 1.0000 | 23.889 |
| permission-check | elf-x86_64-gcc | stripped | BinDiff | 1.0000 | 1 | 1 | 1 | 1.0000 | 8.900 |
| reduced-surface | elf-x86_64-gcc | stripped | PatchLens | 1.0000 | 1 | 1 | 1 | 1.0000 | 17.495 |
| reduced-surface | elf-x86_64-gcc | stripped | ghidriff | 1.0000 | 1 | 1 | 1 | 1.0000 | 29.743 |
| reduced-surface | elf-x86_64-gcc | stripped | BinDiff | 1.0000 | 1 | 1 | 1 | 1.0000 | 10.196 |
| reference-count | elf-x86_64-gcc | stripped | PatchLens | 1.0000 | 1 | 1 | 1 | 1.0000 | 17.298 |
| reference-count | elf-x86_64-gcc | stripped | ghidriff | 1.0000 | 1 | 1 | 1 | 1.0000 | 29.836 |
| reference-count | elf-x86_64-gcc | stripped | BinDiff | 1.0000 | 1 | 1 | 1 | 1.0000 | 8.313 |
| safer-api | elf-x86_64-gcc | stripped | PatchLens | 0.9796 | 0 | 0 | 0 | 0.0000 | 17.105 |
| safer-api | elf-x86_64-gcc | stripped | ghidriff | 0.9796 | 0 | 0 | 1 | 0.0400 | 23.414 |
| safer-api | elf-x86_64-gcc | stripped | BinDiff | 0.9796 | 0 | 0 | 1 | 0.0400 | 8.685 |
| signed-to-unsigned | elf-x86_64-gcc | stripped | PatchLens | 1.0000 | 1 | 1 | 1 | 1.0000 | 15.216 |
| signed-to-unsigned | elf-x86_64-gcc | stripped | ghidriff | 1.0000 | 0 | 0 | 1 | 0.0400 | 24.130 |
| signed-to-unsigned | elf-x86_64-gcc | stripped | BinDiff | 1.0000 | 0 | 1 | 1 | 0.5000 | 11.073 |
| stack-cookie | elf-x86_64-gcc | stripped | PatchLens | 1.0000 | - | - | - | - | 15.214 |
| stack-cookie | elf-x86_64-gcc | stripped | ghidriff | 1.0000 | - | - | - | - | 21.660 |
| stack-cookie | elf-x86_64-gcc | stripped | BinDiff | 1.0000 | - | - | - | - | 12.752 |
| telemetry | elf-x86_64-gcc | stripped | PatchLens | 1.0000 | - | - | - | - | 16.071 |
| telemetry | elf-x86_64-gcc | stripped | ghidriff | 1.0000 | - | - | - | - | 25.724 |
| telemetry | elf-x86_64-gcc | stripped | BinDiff | 1.0000 | - | - | - | - | 14.387 |
| user-pointer-check | elf-x86_64-gcc | stripped | PatchLens | 1.0000 | 1 | 1 | 1 | 1.0000 | 14.477 |
| user-pointer-check | elf-x86_64-gcc | stripped | ghidriff | 1.0000 | 1 | 1 | 1 | 1.0000 | 24.085 |
| user-pointer-check | elf-x86_64-gcc | stripped | BinDiff | 1.0000 | 1 | 1 | 1 | 1.0000 | 15.432 |
| version-metadata | elf-x86_64-gcc | stripped | PatchLens | 1.0000 | - | - | - | - | 15.479 |
| version-metadata | elf-x86_64-gcc | stripped | ghidriff | 1.0000 | - | - | - | - | 20.078 |
| version-metadata | elf-x86_64-gcc | stripped | BinDiff | 1.0000 | - | - | - | - | 14.769 |
