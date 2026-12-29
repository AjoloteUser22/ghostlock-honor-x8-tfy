#ifndef GHOSTLOCK_ADDRESS_SPACE_H
#define GHOSTLOCK_ADDRESS_SPACE_H

#include "profile/model.h"
#include "kernel/target_constants.hpp"
#include <optional>

#include <cstdint>

namespace ghostlock::memory {
    enum class SocFamily : int32_t {
        Qcom = 0,
        Mtk,
        Xring,
        Google,
    };

    /* Addresses derived once from an immutable target profile and the device SoC.
 * This is the authoritative input for image-to-direct-map translation. */
    struct ResolvedAddresses {
        SocFamily soc;
        target::KernelAddress<target::PhysicalAddressDomain> kernel_phys_load;
        /* DRAM base (linear-map PHYS_OFFSET). Defaults to the compiled
         * P0_PHYS_OFFSET; a profile may override it via kernel_phys_offset. */
        uintptr_t phys_offset = 0;
        /* Linear-map VA base: 4.x vendor kernels run the pre-5.4 non-flipped
         * layout (linear map at P0_LINEAR_MAP_BASE = 0xffffffc000000000);
         * 5.4+ flipped kernels run it at P0_PAGE_OFFSET. Derived from the
         * profile's uname_r at init and read-only afterwards. */
        uintptr_t linear_map_base = 0;
        /* Per-boot linear-map KASLR shift X (profile linear_kaslr). The alias
         * of a physical page p is linear_map_base + X + (p - phys_offset).
         * 0 = no shift, which keeps the translation shape of releases that
         * predate the per-boot measurement. */
        uintptr_t linear_map_kaslr = 0;
        target::KernelAddress<target::ImageAddressDomain> init_cred_image;

        int32_t init(const ghostlock::profile::TargetProfile *profile);

        int32_t init_for_soc(const ghostlock::profile::TargetProfile *profile, SocFamily family);

        uintptr_t data_alias(uintptr_t image_addr) const;

        std::optional<target::KernelAddress<target::DirectMapAddressDomain> > data_alias_checked(
            target::KernelAddress<target::ImageAddressDomain> image_address) const noexcept;

        /* Inverse of the linear-map alias: the physical page a direct-map VA
         * points to, i.e. p such that data_alias_checked-style translation
         * yields @alias. Returns std::nullopt when @alias cannot come from
         * this boot's linear map (wrap/out of the 256GB region) — used to
         * reject kernelsnitch mm leaks that are side-channel false positives
         * (data/mm-leak-dram-guard-plan.md). */
        std::optional<target::KernelAddress<target::PhysicalAddressDomain> > linear_map_phys_checked(
            uintptr_t alias) const noexcept;

        /* Linear alias of a raw physical page: the same translation
         * data_alias_checked performs after resolving the image offset,
         * entered with the physical page directly (Design L alias-delivery:
         * the craft page phys comes from the per-boot census, not from an
         * image offset). Returns std::nullopt when @phys sits below
         * phys_offset or the shifted offset leaves the 256GB linear region. */
        std::optional<target::KernelAddress<target::DirectMapAddressDomain> > phys_alias_checked(
            uintptr_t phys) const noexcept;

        /* Design L (alias-delivery): range guard for the census-measured
         * craft page phys — >= kernel_phys_load (the same lower bound the
         * benign target guard bakes into the profile, and the bound the
         * image-domain translation needs), < 8GB (the census window) and
         * page-aligned. Pure predicate so host tests can pin it. */
        [[nodiscard]] static bool craft_page_phys_valid(
            uint64_t phys, uint64_t kernel_phys_load) noexcept;

        [[nodiscard]] uint64_t phys_load() const {
            return kernel_phys_load.value();
        }

        [[nodiscard]] uintptr_t init_cred_image_addr() const {
            return init_cred_image.value();
        }

        [[nodiscard]] const char *soc_name(const ghostlock::profile::TargetProfile *profile) const;
    };
} // namespace ghostlock::memory

#endif
