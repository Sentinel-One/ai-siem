// Loaded with `node --import ./tests/setup.mjs --test ...`.
// Keeps the suite hermetic: no test may read the developer's real OS keychain.
// Child processes spawned with {...process.env} inherit it.
process.env.S1_KEYCHAIN = 'off';

// The server is read-only by default (1.5.5). Most suites exercise write handlers against mocked
// HTTP, so they run with write enabled. tests/readonly-1.5.5.test.mjs unsets or overrides this per
// test to prove the default and the refusals.
if (process.env.S1_READ_ONLY === undefined) process.env.S1_READ_ONLY = 'false';

// Scope guard (lib/scope-guard.js): the suites mock HTTP for the call under test only, so the
// token is treated as reaching one account and the guard stays out of the way. The scope-guard
// suite clears or replaces this per test to prove the multi-account behaviour.
globalThis.__S1_SCOPE_GUARD_TEST_REACH = { scope: 'account', accountCount: 1 };
