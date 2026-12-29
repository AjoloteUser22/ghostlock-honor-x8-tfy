// parse_check_w2va — verifica un perfil GLK1 v2 horneado con W1-v2/W2 image-VA.
// usage: parse_check_w2va <profile.bin> <expected_w1_target_raw_hex> <expected_w2_cred_raw_hex>
#include "profile/binary.h"

#include <cstdio>
#include <cstring>
#include <optional>
#include <string>
#include <string_view>

static std::optional<uint64_t> parse_hex(const char *s) {
    if (!s || !*s) return std::nullopt;
    char *end = nullptr;
    unsigned long long v = std::strtoull(s, &end, 0);
    if (!end || *end) return std::nullopt;
    return static_cast<uint64_t>(v);
}

int main(int argc, char **argv) {
    if (argc != 4) {
        std::fprintf(stderr, "usage: parse_check_w2va <profile.bin> <w1_raw> <w2_raw>\n");
        return 2;
    }
    const auto exp_w1 = parse_hex(argv[2]);
    const auto exp_w2 = parse_hex(argv[3]);
    if (!exp_w1 || !exp_w2) {
        std::fprintf(stderr, "FATAL: bad expected hex args\n");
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
    std::printf("kernel_phys_load = %s\n", fmt_opt(ko.misc.kernel_phys_load).c_str());
    std::printf("kernel_phys_offset = %s\n", fmt_opt(ko.misc.kernel_phys_offset).c_str());
    std::printf("selinux_enforcing_off = 0x%llx\n",
                static_cast<unsigned long long>(ko.offsets.selinux_enforcing));
    std::printf("w1_target_raw = %s\n", fmt_opt(ko.misc.w1_target_raw).c_str());
    std::printf("w1_leaf_zero = %s\n", fmt_opt(ko.misc.w1_leaf_zero).c_str());
    std::printf("w1_restore_target_raw = %s\n",
                fmt_opt(ko.misc.w1_restore_target_raw).c_str());
    std::printf("w1_restore_value_raw = %s\n",
                fmt_opt(ko.misc.w1_restore_value_raw).c_str());
    std::printf("w1_caps_clear_target_raw = %s\n",
                fmt_opt(ko.misc.w1_caps_clear_target_raw).c_str());
    std::printf("w1_post_zero_target_raw = %s\n",
                fmt_opt(ko.misc.w1_post_zero_target_raw).c_str());
    std::printf("w2_cred_raw = %s\n", fmt_opt(ko.misc.w2_cred_raw).c_str());

    int ok = 0;
    int total = 0;
    const auto check = [&](bool cond, const char *name) {
        total++;
        if (cond) ok++;
        else std::fprintf(stderr, "CHECK FAIL: %s\n", name);
    };
    check(ko.route == 2, "route == 2 (select_stack)");
    check(ko.misc.linear_kaslr.has_value(), "linear_kaslr presente");
    check(extras.craft_page_phys.has_value(), "craft_page_phys presente");
    check(ko.offsets.selinux_enforcing == 0x3001001ULL,
          "selinux_enforcing_off == 0x3001001");
    check(ko.misc.kernel_phys_offset.has_value() &&
              *ko.misc.kernel_phys_offset == 0x40000000ULL,
          "kernel_phys_offset == 0x40000000");
    check(ko.misc.w1_target_raw.has_value() && *ko.misc.w1_target_raw == *exp_w1,
          "w1_target_raw == expected");
    check(ko.misc.w2_cred_raw.has_value() && *ko.misc.w2_cred_raw == *exp_w2,
          "w2_cred_raw == expected");
    check(!ko.misc.w1_leaf_zero.has_value() || *ko.misc.w1_leaf_zero == 0ULL,
          "w1_leaf_zero absent/0 (single Credential W1)");
    check(ko.misc.w1_restore_target_raw.has_value() &&
              *ko.misc.w1_restore_target_raw == *exp_w1,
          "w1_restore_target_raw == w1_target_raw (+0)");
    check(ko.misc.w1_restore_value_raw.has_value() &&
              *ko.misc.w1_restore_value_raw != 0 &&
              ((*ko.misc.w1_restore_value_raw >> 24) & 0xff) != 0 &&
              (*ko.misc.w1_restore_value_raw & 0xffffULL) == 0,
          "w1_restore_value_raw low16==0 and byte3!=0");
    check(!ko.misc.w1_caps_clear_target_raw.has_value() ||
              *ko.misc.w1_caps_clear_target_raw == *exp_w1 + 4ULL,
          "w1_caps_clear_target_raw absent or == w1_target_raw + 4");
    check(extras.craft_page_phys.has_value() && ko.misc.kernel_phys_load.has_value() &&
              *extras.craft_page_phys >= *ko.misc.kernel_phys_load,
          "craft_page_phys >= kernel_phys_load (runtime guard)");
    std::printf("checks = %d/%d %s\n", ok, total, ok == total ? "OK" : "FAIL");
    return ok == total ? 0 : 1;
}
