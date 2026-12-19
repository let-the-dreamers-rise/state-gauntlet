// state-gauntlet adapter for andrepatta/hashsig (C++).
// It is the README's "Stateful keys" example, split into commands so a harness can run it as a
// wallet process would. Nothing in the library is patched.
//
//   signer create <state path> <seed hex> <unbalanced depth>     -> prints pubkey hex
//   signer sign   <state path> <seed hex> <msg hex> [lock]       -> prints signature hex
//   signer verify <pubkey hex> <msg hex> <sig hex>               -> ACCEPT / REJECT
// With "lock", the StateIO is wrapped in hashsig::advisorylock (the opt-in cross-process lock).
#include <hashsig/hashsig.h>
#include <hashsig/advisorylock.h>
#include <cstdio>
#include <cstdlib>
#include <string>
using namespace hashsig;

static Bytes unhex(const std::string& s) {
    Bytes out; for (size_t i = 0; i + 1 < s.size(); i += 2) out.push_back((uint8_t)std::stoul(s.substr(i, 2), nullptr, 16));
    return out;
}
static void puthex(ByteSpan b) { for (uint8_t x : b) std::printf("%02x", x); std::printf("\n"); }

int main(int argc, char** argv) {
    if (argc < 5) return 2;
    const std::string cmd = argv[1];
    const Bytes ctx;   // empty context, as in the oracle
    if (cmd == "create") {
        auto io = filestate::New(argv[2]);
        auto key = shrincs::StatefulKey::Create(unhex(argv[3]), shrincs::Structure::Unbalanced((uint8_t)std::atoi(argv[4])), io);
        if (!key) { std::fprintf(stderr, "create failed: %d\n", (int)key.error()); return 1; }
        puthex(key.value()->public_key());
        return 0;
    }
    if (cmd == "sign") {
        std::shared_ptr<state::StateIO> io = filestate::New(argv[2]);
        if (argc > 5 && std::string(argv[5]) == "lock") {
            auto locked = advisorylock::AdvisoryLockIO::Open(io, std::string(argv[2]) + ".lock");
            if (!locked) { std::fprintf(stderr, "lock contended: %d\n", (int)locked.error()); return 3; }
            io = locked.value();
        }
        auto key = shrincs::StatefulKey::Open(unhex(argv[3]), io);
        if (!key) { std::fprintf(stderr, "open failed: %d\n", (int)key.error()); return 1; }
        auto sig = key.value()->Sign(unhex(argv[4]), ctx);
        if (!sig) { std::fprintf(stderr, "sign failed: %d\n", (int)sig.error()); return 1; }
        puthex(sig.value());
        return 0;
    }
    if (cmd == "verify") {
        std::puts(shrincs::Verify(unhex(argv[3]), unhex(argv[4]), ctx, unhex(argv[2])) ? "ACCEPT" : "REJECT");
        return 0;
    }
    return 2;
}
