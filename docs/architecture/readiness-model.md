# Component Readiness Model

Release versions and production qualification are tracked independently in `coverage/capabilities/readiness.toml`.

## Readiness levels

| Level | Classification | Requirement |
|---|---|---|
| `R0` | Planned | Design and scope defined |
| `R1` | Experimental | Functional implementation with unit tests |
| `R2` | Tested | Automated correctness and property coverage |
| `R3` | Interoperable | Independent implementation compatibility verified |
| `R4` | Pilot-ready | Performance, resilience, and recovery verified |
| `R5` | Production-ready | Supported releases, operational evidence, and published limitations |

## Qualification dimensions

| Dimension | Weight |
|---|---:|
| Protocol and semantic correctness | 25% |
| Interoperability | 15% |
| Reliability and recovery | 15% |
| Security engineering | 15% |
| Performance and resource efficiency | 10% |
| Architecture and maintainability | 10% |
| Documentation and usability | 5% |
| Operations and observability | 5% |
| **Total** | **100%** |

## Qualification thresholds

| Score | Maximum classification |
|---:|---|
| `< 50` | `R1` Experimental |
| `50 - 69` | `R2` Tested |
| `70 - 84` | `R3` Interoperable |
| `85 - 94` | `R4` Pilot-ready |
| `95 - 100` | `R5` Production-ready candidate |

## Mandatory gate rule

A weighted score never overrides a failed mandatory gate.
A component cannot reach `R5` with unresolved correctness errors, unsafe resource growth, broken view isolation, missing recovery evidence, or unsupported mandatory RFC obligations inside its advertised scope.
