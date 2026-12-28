# Tests

Run commands from this directory with Python 3 and a C compiler. Network suites use local servers; `proxytest.py` also needs `openssl`. Install the Python dependencies with `python3 -m pip install cryptography PyYAML`.

## Behavioral suites

| Suite | Coverage | Command |
|---|---|---|
| `ci_test.py` | Build workflow planning, target selection and artifact packaging | `python3 ci_test.py` |
| `sources_test.py` | Source manifest paths with LF and CRLF line endings | `python3 sources_test.py` |
| `clitest.py` | CLI operations, aliases, files, stdin, encoding, conversion and errors | `python3 clitest.py ../hpwnr` |
| `rules.py` | Argument permutations, duplicate options, error side effects and CLI/bridge parity | `python3 rules.py ../hpwnr [scale]` |
| `formats.py` | Independently parsed JSON, YAML and URI output | `python3 formats.py ../hpwnr` |
| `httptest.py` | HTTP framing, malformed responses, redirects and certificate checks | `python3 httptest.py ../hpwnr` |
| `proxytest.py` | HTTP/SOCKS5 proxies, authentication, bypass rules, IDN and output paths | `python3 proxytest.py ../hpwnr` |
| `bridgetest.py` | Bridge requests, limits, parallel handling, LAN policy and lifecycle | `python3 bridgetest.py ../hpwnr [random_cases] [seed]` |
| `timeouts.py` | Silent peers, TLS stalls, partial bodies and idle timeouts | `python3 timeouts.py` |
| `modules.py` | Full and reduced feature builds and converter behavior | `python3 modules.py [variant ...]` |

`common.py` provides shared fixtures. `rules.py` keeps deterministic regressions at every scale; `scale` changes only its random-case count. `timeouts.py` builds a test binary with 1.5-second limits; pass `BINARY [idle_seconds]` to test an existing one (default idle timeout: 7 seconds). Unsupported timeout scenarios are reported as skips. Set `HPWNR_TEST_STRESS=1` to enable the optional 100-client bridge load smoke; normal bridge tests check overlapping requests without benchmarking throughput.

`clitest.py` accepts optional no-network and virtual-Windows-path binaries: `python3 clitest.py ../hpwnr ../hpwnr-nonet ../hpwnr_pw`. Build the third with `-DHPWNR_TESTING -DHPWNR_TEST_WIN_PATHS`; path simulation runs only on POSIX.

## C converter suites

`sbtest.c` covers sing-box conversion, `mhtest.c` covers Mihomo, and `convtest.c` covers shared readers, JSON/YAML helpers, URI generation and certificate handling. Example:

```sh
EXTRA_SRC=tests/sbtest.c sh ../scripts/build.sh gcc sbtest -Dmain=hpwnr_main
./sbtest
```

Repeat with `mhtest` or `convtest`. `modules.py` runs these suites for relevant build variants and checks public output with `formats.py`. Tests do not load generated output into sing-box or Mihomo cores, so passing does not guarantee core compatibility.

## Library and JNI

```sh
sh ../scripts/build.sh gcc ../libhpwnr.so -shared -fPIC -fvisibility=hidden -DHPWNR_EXPORT -Dmain=hpwnr_main
gcc -o libtest libtest.c -I../src -I../src/core -L.. -lhpwnr -pthread -lm -Wl,-rpath,'$ORIGIN/..'
./libtest
```

`libtest.c` checks results, structured messages, settings, cancellation, bridge callbacks and concurrent calls. Its allocation-failure exercise is Linux-specific and disabled under sanitizers with `HPWNR_TEST_NO_OOM=1`.

`JniTest.java` checks the Java boundary, UTF-8, settings, cancellation, callbacks and repeated calls. It needs a JDK and a JNI-enabled library:

```sh
sh ../scripts/build.sh gcc ../libhpwnr.so -shared -fPIC -fvisibility=hidden -DHPWNR_EXPORT -DHPWNR_JNI -Dmain=hpwnr_main -I"$JAVA_HOME/include" -I"$JAVA_HOME/include/linux"
javac -d jt ../android/Hpwnr.java JniTest.java
java -Xcheck:jni -Djava.library.path=.. -cp jt JniTest
```

## Sanitizers and fuzzing

ASan/UBSan detect invalid memory accesses and undefined behavior; they do not replace checks of conversion meaning. For example:

```sh
FLAGS="-O1 -g -fsanitize=address,undefined" LDGC="-fsanitize=address,undefined" sh ../scripts/build.sh gcc hpwnr_asan
```

`fuzz.c` exercises CLI input, converters, JSON and URLs through libFuzzer. Run from the repository root:

```sh
EXTRA_SRC=tests/fuzz.c FLAGS="-O1 -g" LDGC= sh scripts/build.sh clang fuzz_hpwnr -fsanitize=fuzzer,address,undefined -DHPWNR_EXPORT -Dmain=hpwnr_main
mkdir -p corpus
ASAN_OPTIONS=detect_leaks=0 ./fuzz_hpwnr -max_total_time=120 corpus
```

Use synthetic, non-sensitive seed inputs. A short run with an empty corpus gives limited deep-converter coverage. Repeated-call tests and runs with leak detection disabled do not prove leak freedom.

The manually dispatched `.github/workflows/test.yml` runs workflow and source-manifest checks, behavioral/module/API/JNI tests, sanitizers and a two-minute fuzz session. Timing-dependent or platform-specific checks should report unsupported scenarios explicitly.
