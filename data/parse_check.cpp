// parse_check — verifica un perfil GLK1 v2 horneado para TFY-LX3 (regenerado
// v18.28 tras limpieza de /tmp; spec handoff v18.26 §3).
// Imprime: release/route/linear_kaslr/craft_page_phys/selinux_enforcing_off/
// kernel_phys_offset/w1_target_raw y 6 checks. NO imprime kernel_phys_load
// (esa línea es del gen-out.txt del generador).
#include "profile/binary.h"

#include <cstdio>
#include <cstring>
#include <optional>
#include <string>
#include <string_view>

int main(int argc, char **argv) {
    if (argc != 2) {
        std::fprintf(stderr, "usage: parse_check <profile.bin>\n");
        return 2;
    }
    FILE *f = std::fopen(argv[1], "rb");
    if (!f) {
        std::perror("open");
        return 2;
    }
    std::string doc;
    char buf[4096];
    size_t n;
    while ((n = std::fread(buf, 1, sizeof buf, f)) > 0) doc.append(buf, n);
    std::fclose(f);

    ghostlock::profile::kernel_offsets ko{};
    char release[256];
    std::memset(release, 0, sizeof release);
    ghostlock::binary_profile::component_ids ids{};
    ghostlock::binary_profile::profile_extras extras{};
    const int32_t rc = ghostlock::binary_profile::parse_ex(
        std::string_view(doc), &ko, release, sizeof release, &ids, &extras);
    if (rc != 0) {
        std::fprintf(stderr, "FATAL: parse_ex rc=%d\n", rc);
        return 1;
    }

    const auto fmt_opt = [](const std::optional<uint64_t> &v) -> std::string {
        if (!v) return "ausente";
        char b[32];
        std::snprintf(b, sizeof b, "0x%llx", static_cast<unsigned long long>(*v));
        return b;
    };

    std::printf("release = %s\n", release);
    std::printf("route = %u\n", static_cast<unsigned>(ko.route));
    std::printf("linear_kaslr = %s\n", fmt_opt(ko.misc.linear_kaslr).c_str());
    std::printf("craft_page_phys = %s\n", fmt_opt(extras.craft_page_phys).c_str());
    std::printf("selinux_enforcing_off = 0x%llx\n",
                static_cast<unsigned long long>(ko.offsets.selinux_enforcing));
    std::printf("kernel_phys_offset = %s\n", fmt_opt(ko.misc.kernel_phys_offset).c_str());
    std::printf("w1_target_raw = %s\n", fmt_opt(ko.misc.w1_target_raw).c_str());

    int ok = 0;
    int total = 0;
    const auto check = [&](bool cond, const char *name) {
        total++;
        if (cond) {
            ok++;
        } else {
            std::fprintf(stderr, "CHECK FAIL: %s\n", name);
        }
    };
    check(ko.route == 2, "route == 2 (select_stack)");
    check(ko.misc.linear_kaslr.has_value(), "linear_kaslr presente");
    check(extras.craft_page_phys.has_value(), "craft_page_phys presente");
    check(ko.offsets.selinux_enforcing == 0x3001001ULL,
          "selinux_enforcing_off == 0x3001001");
    check(ko.misc.kernel_phys_offset.has_value() &&
              *ko.misc.kernel_phys_offset == 0x40000000ULL,
          "kernel_phys_offset == 0x40000000");
    check(!ko.misc.w1_target_raw.has_value(), "w1_target_raw ausente");
    std::printf("checks = %d/%d %s\n", ok, total, ok == total ? "OK" : "FAIL");
    return ok == total ? 0 : 1;
}
