/*
 * Host vectors for ResolvedAddresses: the DRAM-base (phys_offset) override and
 * its effect on the image->direct-map translation. No Android headers are
 * needed; init_for_soc takes the SoC family explicitly.
 */

#include "kernel/target.h"
#include "memory/address_space.h"
#include "profile/model.h"

#include <cassert>
#include <cstdint>
#include <cstdio>

namespace {
    using ghostlock::memory::ResolvedAddresses;
    using ghostlock::memory::SocFamily;

    ghostlock::profile::kernel_offsets make_transport(uint64_t init_cred,
                                                      std::optional<uint64_t> phys_load,
                                                      std::optional<uint64_t> phys_offset) {
        ghostlock::profile::kernel_offsets values{};
        values.uname_r = "test";
        values.offsets.init_cred = init_cred;
        values.misc.kernel_phys_load = phys_load;
        values.misc.kernel_phys_offset = phys_offset;
        return values;
    }

    /* Full-shape transport: uname drives the linear-map base generation and
     * kaslr carries the per-boot linear-map shift X. */
    ghostlock::profile::kernel_offsets make_transport_full(const char *uname,
                                                           std::optional<uint64_t> phys_load,
                                                           std::optional<uint64_t> phys_offset,
                                                           std::optional<uint64_t> kaslr) {
        ghostlock::profile::kernel_offsets values{};
        values.uname_r = uname;
        values.offsets.init_cred = 0x1000;
        values.misc.kernel_phys_load = phys_load;
        values.misc.kernel_phys_offset = phys_offset;
        values.misc.linear_kaslr = kaslr;
        return values;
    }
}

int main() {
    using ghostlock::kernel::KIMAGE_TEXT_BASE;
    using ghostlock::kernel::P0_PAGE_OFFSET;
    using ghostlock::kernel::P0_PHYS_OFFSET;

    const uint64_t off = 0x237a0e8; /* e.g. selinux_enforcing */
    const uint64_t image = KIMAGE_TEXT_BASE + off;

    /* MTK6893 (moto): image phys 0x40080000, DRAM base 0x40000000. With the
     * profile override the translation resolves; without it (default
     * P0_PHYS_OFFSET = 0x80000000) the physical sits below the base and the
     * translation is rejected. */
    {
        const auto transport = make_transport(0x1000, 0x40080000ULL, 0x40000000ULL);
        ghostlock::profile::TargetProfile profile(transport);
        ResolvedAddresses addresses;
        assert(addresses.init_for_soc(&profile, SocFamily::Mtk) == 0);
        assert(addresses.phys_offset == 0x40000000ULL);
        const uintptr_t alias = addresses.data_alias(image);
        assert(alias == (static_cast<uintptr_t>(0x80000ULL + off) | P0_PAGE_OFFSET));
        assert(alias != 0);
    }

    {
        const auto transport = make_transport(0x1000, 0x40080000ULL, std::nullopt);
        ghostlock::profile::TargetProfile profile(transport);
        ResolvedAddresses addresses;
        assert(addresses.init_for_soc(&profile, SocFamily::Mtk) == 0);
        assert(addresses.phys_offset == P0_PHYS_OFFSET);
        assert(addresses.data_alias(image) == 0);
    }

    /* Absent override keeps the compiled default for every existing device. */
    {
        const auto transport = make_transport(0x1000, 0xa8000000ULL, std::nullopt);
        ghostlock::profile::TargetProfile profile(transport);
        ResolvedAddresses addresses;
        assert(addresses.init_for_soc(&profile, SocFamily::Qcom) == 0);
        assert(addresses.phys_offset == P0_PHYS_OFFSET);
    }

    /* TFY-LX3 boot#7 shape: 4.19 vendor kernel (pre-5.4 non-flipped layout),
     * image loaded at DRAM base + TEXT_OFFSET, per-boot linear KASLR X.
     * Ground truth: with X = 0x2bc0000000 the gate#6 slab pointers
     * (0xffffffebe98630c0 / 0xffffffebc13b83c0) translate to physical offsets
     * 663MB / 19.7MB inside the 6GB DRAM, and the selinux_state alias lands
     * at 0xffffffebc1381000, next to them. */
    {
        const auto transport = make_transport_full("4.19.157-perf+", 0x80080000ULL,
                                                   0x80000000ULL, 0x2bc0000000ULL);
        ghostlock::profile::TargetProfile profile(transport);
        ResolvedAddresses addresses;
        assert(addresses.init_for_soc(&profile, SocFamily::Qcom) == 0);
        assert(addresses.linear_map_base == 0xffffffc000000000ULL);
        assert(addresses.linear_map_kaslr == 0x2bc0000000ULL);
        const uintptr_t alias = addresses.data_alias(image);
        assert(alias == 0xffffffebc0080000ULL + off);
        assert(alias != 0);
    }

    /* Same 4.19 kernel without the per-boot X: the base still moves to the
     * non-flipped PAGE_OFFSET, shift 0. */
    {
        const auto transport = make_transport_full("4.19.157-perf+", 0x80080000ULL,
                                                   0x80000000ULL, std::nullopt);
        ghostlock::profile::TargetProfile profile(transport);
        ResolvedAddresses addresses;
        assert(addresses.init_for_soc(&profile, SocFamily::Qcom) == 0);
        assert(addresses.linear_map_kaslr == 0);
        const uintptr_t alias = addresses.data_alias(image);
        assert(alias == 0xffffffc0023fa0e8ULL);
    }

    /* 5.4+ flipped layout: the linear map starts at P0_PAGE_OFFSET and the
     * shift applies the same way. */
    {
        const auto transport = make_transport_full("5.15.104-android13", 0x40080000ULL,
                                                   0x40000000ULL, 0x140000000ULL);
        ghostlock::profile::TargetProfile profile(transport);
        ResolvedAddresses addresses;
        assert(addresses.init_for_soc(&profile, SocFamily::Qcom) == 0);
        assert(addresses.linear_map_base == P0_PAGE_OFFSET);
        const uintptr_t alias = addresses.data_alias(image);
        assert(alias == (P0_PAGE_OFFSET + 0x140000000ULL + 0x80000ULL + off));
    }

    /* A non-1GB-aligned or out-of-region shift must reject the profile. */
    {
        const auto transport = make_transport_full("4.19.157-perf+", 0x80080000ULL,
                                                   0x80000000ULL, 0x2bc0000001ULL);
        ghostlock::profile::TargetProfile profile(transport);
        ResolvedAddresses addresses;
        assert(addresses.init_for_soc(&profile, SocFamily::Qcom) == -1);
    }
    {
        const auto transport = make_transport_full("4.19.157-perf+", 0x80080000ULL,
                                                   0x80000000ULL, uint64_t{1} << 38);
        ghostlock::profile::TargetProfile profile(transport);
        ResolvedAddresses addresses;
        assert(addresses.init_for_soc(&profile, SocFamily::Qcom) == -1);
    }

    /* Inverse translation (linear_map_phys_checked) with ground truth from
     * the kernelsnitch mm leaks of the 2026-12-24 gates
     * (data/mm-leak-dram-guard-plan.md). Valid mms translate to early-DRAM
     * physical pages — including p < phys_offset (memstart negative) — and
     * the annotated side-channel false positives must reject. */
    {
        const auto transport = make_transport_full("4.19.157-perf+", 0x80080000ULL,
                                                   0x80000000ULL, 0x2bc0000000ULL);
        ghostlock::profile::TargetProfile profile(transport);
        ResolvedAddresses addresses;
        assert(addresses.init_for_soc(&profile, SocFamily::Qcom) == 0);
        /* boot#7 gate#6 slab pointers: p = 0xa98630c0 / 0x813b83c0. */
        const auto p1 = addresses.linear_map_phys_checked(0xffffffebe98630c0ULL);
        assert(p1 && p1->value() == 0xa98630c0ULL);
        const auto p2 = addresses.linear_map_phys_checked(0xffffffebc13b83c0ULL);
        assert(p2 && p2->value() == 0x813b83c0ULL);
        /* Round trip through the forward alias. */
        assert(addresses.data_alias(image) != 0);
    }
    {
        /* boot#15 leak: p = 0x4317a940 (≈1.06GB, BELOW phys_offset — the
         * memstart-negative branch must not wrap). */
        const auto transport = make_transport_full("4.19.157-perf+", 0x80080000ULL,
                                                   0x80000000ULL, 0x4c0000000ULL);
        ghostlock::profile::TargetProfile profile(transport);
        ResolvedAddresses addresses;
        assert(addresses.init_for_soc(&profile, SocFamily::Qcom) == 0);
        const auto p = addresses.linear_map_phys_checked(0xffffffc48317a940ULL);
        assert(p && p->value() == 0x4317a940ULL);
    }
    {
        /* Annotated garbage leaks must reject: boot#14 (p wraps negative) and
         * boot#21 (p ≈ −27GB). Both passed the old window-only check and
         * poisoned their gates. */
        {
            const auto transport = make_transport_full("4.19.157-perf+", 0x80080000ULL,
                                                       0x80000000ULL, 0x1ac0000000ULL);
            ghostlock::profile::TargetProfile profile(transport);
            ResolvedAddresses addresses;
            assert(addresses.init_for_soc(&profile, SocFamily::Qcom) == 0);
            assert(!addresses.linear_map_phys_checked(0xffffffb3edebf440ULL).has_value());
        }
        {
            const auto transport = make_transport_full("4.19.157-perf+", 0x80080000ULL,
                                                       0x80000000ULL, 0x9c0000000ULL);
            ghostlock::profile::TargetProfile profile(transport);
            ResolvedAddresses addresses;
            assert(addresses.init_for_soc(&profile, SocFamily::Qcom) == 0);
            assert(!addresses.linear_map_phys_checked(0xffffff9424251a40ULL).has_value());
        }
    }

    /* Design L (alias-delivery): phys_alias_checked is the forward alias of a
     * raw physical page — round-trips linear_map_phys_checked for every page
     * at/above phys_offset, and rejects pages below it. */
    {
        const auto transport = make_transport_full("4.19.157-perf+", 0x80080000ULL,
                                                   0x80000000ULL, 0x34c0000000ULL);
        ghostlock::profile::TargetProfile profile(transport);
        ResolvedAddresses addresses;
        assert(addresses.init_for_soc(&profile, SocFamily::Qcom) == 0);
        for (const uint64_t phys : {0x80080000ULL, 0x86b69000ULL, 0xadad0000ULL,
                                    0x1254fd000ULL}) {
            const auto alias = addresses.phys_alias_checked(phys);
            assert(alias.has_value());
            const auto back =
                    addresses.linear_map_phys_checked(alias->value());
            assert(back.has_value() && back->value() == phys);
        }
        assert(!addresses.phys_alias_checked(0x7fff0000ULL).has_value());
        /* craft_page_phys_valid: the range guard the alias prepare relies on. */
        assert(ResolvedAddresses::craft_page_phys_valid(0xadad0000ULL, 0x80080000ULL));
        assert(ResolvedAddresses::craft_page_phys_valid(0x86b69000ULL, 0x80080000ULL));
        assert(!ResolvedAddresses::craft_page_phys_valid(0x80000000ULL, 0x80080000ULL));
        assert(!ResolvedAddresses::craft_page_phys_valid(uint64_t{1} << 33, 0x80080000ULL));
        assert(!ResolvedAddresses::craft_page_phys_valid(0xadad0800ULL, 0x80080000ULL));
    }

    std::puts("address_space_test: ok");
    return 0;
}
