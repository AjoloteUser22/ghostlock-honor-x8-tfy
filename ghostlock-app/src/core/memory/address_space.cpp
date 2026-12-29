#include "memory/address_space.h"

#include "kernel/target.h"

#include <cerrno>
#include <array>
#include <cstring>
#include <string_view>
#include <strings.h>

/* Measured direct-map end. Defaults to the built-in bound and can only be
 * narrowed by a rooted /proc/iomem dump (apply_iomem_cache). KernelSnitch
 * reads it to bound its scan; it is never an authority wider than target.h. */
namespace ghostlock::kernel {
    uint64_t g_direct_map_end = DIRECT_MAP_END;
} // namespace ghostlock::kernel

namespace ghostlock::memory {
#if defined(__ANDROID__)
#include <sys/system_properties.h>
#endif

#include <limits>

    /* Android property lookup is unavailable in host fixed-vector tests. The
 * non-Android branch keeps the QCOM default so the deterministic SoC-specific
 * derivations below can be exercised on the host; production is unchanged. */
#if defined(__ANDROID__)
    static SocFamily detect_target_soc(void) {
        std::array < char, 256 > value{};
        const char *keys[] = {
            "ro.soc.manufacturer", "ro.soc.model",
            "ro.board.platform", nullptr
        };
        for (int32_t i = 0; keys[i]; ++i) {
            if (__system_property_get(keys[i], value.data()) <= 0 || !value[0]) continue;
            if (strncasecmp(value.data(), "google", 6) == 0 ||
                strncasecmp(value.data(), "tensor", 6) == 0 ||
                (i > 0 && (strncasecmp(value.data(), "gs", 2) == 0 ||
                           strncasecmp(value.data(), "zuma", 4) == 0))) {
                return SocFamily::Google;
            }
        }
        for (int32_t i = 0; keys[i]; ++i) {
            if (__system_property_get(keys[i], value.data()) <= 0 || !value[0]) continue;
            if (strncasecmp(value.data(), "mediatek", 8) == 0 ||
                strncasecmp(value.data(), "mtk", 3) == 0 ||
                (i > 0 && strncasecmp(value.data(), "mt", 2) == 0)) {
                return SocFamily::Mtk;
            }
        }
        for (int32_t i = 0; keys[i]; ++i) {
            if (__system_property_get(keys[i], value.data()) <= 0 || !value[0]) continue;
            if (strncasecmp(value.data(), "xring", 5) == 0 ||
                (i > 0 && strncasecmp(value.data(), "o1", 2) == 0)) {
                return SocFamily::Xring;
            }
        }
        return SocFamily::Qcom;
    }
#else
    static SocFamily detect_target_soc(void) {
        return SocFamily::Qcom;
    }
#endif

    int32_t ResolvedAddresses::init_for_soc(const profile::TargetProfile *profile,
                                        SocFamily family) {
        const profile::kernel_offsets *values = profile->values();
        if (!values || !values->uname_r || !values->offsets.init_cred) {
            errno = EINVAL;
            return -1;
        }
        *this = ResolvedAddresses{};
        soc = family;
        /* KASLR shift of the linear map: 1GB-aligned (ARM64_MEMSTART_ALIGN =
         * PUD_SHIFT for 4K/VA39) and inside the 256GB linear region. A profile
         * value violating either bound is rejected instead of clamped. */
        linear_map_kaslr = static_cast<uintptr_t>(values->misc.linear_kaslr.value_or(0));
        if (linear_map_kaslr >= (uintptr_t{1} << 38) ||
            (linear_map_kaslr & ((uintptr_t{1} << 30) - 1)) != 0) {
            errno = EINVAL;
            return -1;
        }
        /* 5.4 flipped the arm64 kernel VA layout (commit 14c127c957c1): from
         * that generation on the linear map starts at VA_START (P0_PAGE_OFFSET)
         * instead of the non-flipped PAGE_OFFSET (P0_LINEAR_MAP_BASE). An
         * unparseable uname_r keeps the flipped shape of earlier releases. */
        unsigned long major = 0;
        const char *p = values->uname_r;
        for (; *p >= '0' && *p <= '9'; ++p) {
            major = major * 10u + static_cast<unsigned long>(*p - '0');
        }
        const bool flipped = (p == values->uname_r) || major >= 5;
        linear_map_base = flipped ? kernel::P0_PAGE_OFFSET : kernel::P0_LINEAR_MAP_BASE;
        const auto image = target::KernelAddress<target::ImageAddressDomain>(kernel::KIMAGE_TEXT_BASE)
                .checked_add(values->offsets.init_cred);
        if (!image) {
            errno = ERANGE;
            return -1;
        }
        init_cred_image = *image;
        /* DRAM base for the image->direct-map translation: profile override
         * wins, otherwise the compiled P0 default keeps every existing
         * device byte-identical. */
        phys_offset = static_cast<uintptr_t>(
            values->misc.kernel_phys_offset.value_or(kernel::P0_PHYS_OFFSET));
        if (values->misc.kernel_phys_load.value_or(0)) {
            kernel_phys_load = target::KernelAddress<target::PhysicalAddressDomain>(
                values->misc.kernel_phys_load.value_or(0));
        } else if (soc == SocFamily::Mtk || soc == SocFamily::Google) {
            /* Tensor G4/G5 (zumapro) loads the Image at the DRAM base like MTK. */
            kernel_phys_load = target::KernelAddress<target::PhysicalAddressDomain>(
                kernel::KIMAGE_TEXT_BASE - kernel::MTK_VADDR_BASE);
        } else if (soc == SocFamily::Xring) {
            kernel_phys_load = target::KernelAddress<target::PhysicalAddressDomain>(
                kernel::XRING_KERNEL_PHYS_LOAD);
        } else if (std::string_view(values->uname_r).starts_with("6.12.")) {
            kernel_phys_load = target::KernelAddress<target::PhysicalAddressDomain>(
                kernel::QC_GKI_6_12_PHYS_LOAD);
        } else {
            kernel_phys_load = target::KernelAddress<target::PhysicalAddressDomain>(
                kernel::P0_KERNEL_PHYS_LOAD);
        }
        return 0;
    }

    int32_t ResolvedAddresses::init(const profile::TargetProfile *profile) {
        return init_for_soc(profile, detect_target_soc());
    }

    uintptr_t ResolvedAddresses::data_alias(uintptr_t image_addr) const {
        const auto result = data_alias_checked(
            target::KernelAddress<target::ImageAddressDomain>(image_addr));
        return result ? result->value() : 0;
    }

    std::optional<target::KernelAddress<target::DirectMapAddressDomain> >
    ResolvedAddresses::data_alias_checked(
        target::KernelAddress<target::ImageAddressDomain> image_address) const noexcept {
        const uintptr_t image = image_address.value();
        if (image < kernel::KIMAGE_TEXT_BASE) return std::nullopt;
        const uintptr_t offset = image - kernel::KIMAGE_TEXT_BASE;
        const auto physical = kernel_phys_load.checked_add(offset);
        if (!physical || physical->value() < phys_offset) return std::nullopt;
        const uintptr_t dram_offset = physical->value() - phys_offset;
        /* The kernel computes memstart_addr = phys_offset - X (X =
         * linear_map_kaslr, per boot), so the linear alias of a physical page
         * p is linear_map_base + X + (p - phys_offset). Keep the sum inside
         * the 256GB linear region; reject instead of wrapping. */
        const uintptr_t shifted = linear_map_kaslr + dram_offset;
        if (shifted < linear_map_kaslr || shifted >= (uintptr_t{1} << 38)) {
            return std::nullopt;
        }
        const uintptr_t direct = linear_map_base + shifted;
        return target::KernelAddress<target::DirectMapAddressDomain>(direct);
    }

    std::optional<target::KernelAddress<target::DirectMapAddressDomain> >
    ResolvedAddresses::phys_alias_checked(uintptr_t phys) const noexcept {
        /* Same linear-map translation as data_alias_checked, entered with the
         * physical page directly. Deliberately NOT a refactor of
         * data_alias_checked: that function is on the attack path and its
         * generated code must not move (cmp_disasm contract). */
        if (phys < phys_offset) return std::nullopt;
        const uintptr_t dram_offset = phys - phys_offset;
        const uintptr_t shifted = linear_map_kaslr + dram_offset;
        if (shifted < linear_map_kaslr || shifted >= (uintptr_t{1} << 38)) {
            return std::nullopt;
        }
        return target::KernelAddress<target::DirectMapAddressDomain>(
            linear_map_base + shifted);
    }

    bool ResolvedAddresses::craft_page_phys_valid(uint64_t phys,
                                                  uint64_t kernel_phys_load) noexcept {
        return phys >= kernel_phys_load && phys < (uint64_t{1} << 33) &&
               (phys & 0xfffu) == 0;
    }

    std::optional<target::KernelAddress<target::PhysicalAddressDomain> >
    ResolvedAddresses::linear_map_phys_checked(uintptr_t alias) const noexcept {
        /* Inverse of the linear-map alias above: the kernel computes
         * memstart_addr = phys_offset - X, so a physical page p aliases to
         * linear_map_base + X + (p - phys_offset) with p allowed BELOW
         * phys_offset (DRAM starts under PO on this vendor) — the offset
         * from base+X is signed. The uintptr_t difference wraps into the
         * correct two's-complement value for the VA magnitudes involved. */
        const long long diff = static_cast<long long>(alias - linear_map_base) -
                               static_cast<long long>(linear_map_kaslr);
        const long long p = static_cast<long long>(phys_offset) + diff;
        if (p < 0 || p >= (1LL << 38)) {
            return std::nullopt;
        }
        return target::KernelAddress<target::PhysicalAddressDomain>(static_cast<uintptr_t>(p));
    }

    const char *ResolvedAddresses::soc_name(const profile::TargetProfile *profile) const {
        if (soc == SocFamily::Mtk) return "mtk";
        if (soc == SocFamily::Xring) return "xring";
        const profile::kernel_offsets *values = profile->values();
        if (soc == SocFamily::Google) {
            return values && values->misc.kernel_phys_load.value_or(0) ? "google/tensor" : "tensor";
        }
        return values && !values->misc.kernel_phys_load.value_or(0) && values->uname_r &&
               std::string_view(values->uname_r).starts_with("6.12.")
                   ? "qcom/6.12"
                   : "qcom/other";
    }
} // namespace ghostlock::memory
