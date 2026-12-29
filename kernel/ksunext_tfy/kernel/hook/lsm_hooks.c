#include <linux/lsm_hooks.h>
#include <linux/uidgid.h>
#include <linux/version.h>
#include <linux/binfmts.h>
#include <linux/err.h>
#include <linux/atomic.h>

#include "klog.h" // IWYU pragma: keep
#include "runtime/ksud_boot.h"
#include "compat/kernel_compat.h"
#include "hook/patch_memory.h"
#include "setuid_hook.h"
#include "manager/throne_tracker.h"
#include "manager/manager_identity.h"

#ifndef KSU_KPROBES_HOOK

#if LINUX_VERSION_CODE < KERNEL_VERSION(4, 10, 0) ||                           \
	defined(CONFIG_IS_HW_HISI) || defined(CONFIG_KSU_ALLOWLIST_WORKAROUND)
struct key *init_session_keyring = NULL;

static int ksu_key_permission(key_ref_t key_ref, const struct cred *cred,
			      unsigned perm)
{
	if (init_session_keyring != NULL) {
		return 0;
	}
	if (strcmp(current->comm, "init")) {
		// we are only interested in `init` process
		return 0;
	}
	init_session_keyring = cred->session_keyring;
	pr_info("kernel_compat: got init_session_keyring\n");
	return 0;
}
#endif

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 3, 0)
static int ksu_inode_rename(struct mnt_idmap *idmap, struct inode *old_dir, struct dentry *old_dentry,
			    struct inode *new_dir, struct dentry *new_dentry)
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(5, 12, 0)
static int ksu_inode_rename(struct user_namespace *mnt_userns, struct inode *old_dir, struct dentry *old_dentry,
			    struct inode *new_dir, struct dentry *new_dentry)
#else
static int ksu_inode_rename(struct inode *old_dir, struct dentry *old_dentry,
			    struct inode *new_dir, struct dentry *new_dentry)
#endif
{
	// skip kernel threads
	if (!current->mm) {
		return 0;
	}

	// skip non system uid
	if (current_uid().val != 1000) {
		return 0;
	}

	if (!old_dentry || !new_dentry) {
		return 0;
	}

	// Use d_name.name instead of the dangerous d_iname 
	// which can cause OOPS when the dentry is in an inconsistent state during rename
	if (strcmp(new_dentry->d_name.name, "packages.list")) {
		return 0;
	}

	char path[128];
	char *buf = dentry_path_raw(new_dentry, path, sizeof(path));
	if (IS_ERR(buf)) {
		pr_err("dentry_path_raw failed.\n");
		return 0;
	}

	if (!strstr(buf, "/system/packages.list")) {
		return 0;
	}

	// Do not track anything until the system has fully booted.
	// Parsing files during early boot from an LSM hook can causes VFS deadlocks
	if (!ksu_boot_completed) {
		return 0;
	}

	pr_debug("renameat: %s -> %s, new path: %s\n", old_dentry->d_name.name,
		new_dentry->d_name.name, buf);

	// Thread-safe execution using atomic operations to prevent race conditions
	// if system_server threads execute this hook concurrently.
	static atomic_t first_time = ATOMIC_INIT(1);

	// atomic_xchg swaps the value to 0 and returns the old value.
	// If the old value was 1, we are the first thread to reach here.
	if (atomic_xchg(&first_time, 0) == 1 || ksu_is_manager_appid_valid()) {
		track_throne(true);
	} else {
		track_throne(false);
	}

	return 0;
}

static int ksu_task_fix_setuid(struct cred *new, const struct cred *old,
			       int flags)
{
	kuid_t new_uid = new->uid;

	return ksu_handle_setresuid(old->uid.val, new_uid.val);
}

#ifndef DEVPTS_SUPER_MAGIC
#define DEVPTS_SUPER_MAGIC	0x1cd1
#endif

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 3, 0)
int ksu_inode_permission(struct mnt_idmap *idmap, struct inode *inode, int mask)
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(5, 12, 0)
int ksu_inode_permission(struct user_namespace *mnt_userns, struct inode *inode, int mask)
#else
int ksu_inode_permission(struct inode *inode, int mask)
#endif
{
	if (unlikely(inode && inode->i_sb && inode->i_sb->s_magic == DEVPTS_SUPER_MAGIC)) {
		// __ksu_handle_devpts(inode);
	}
	return 0;
}

/* TFY 4.19 late-load: security_add_hooks() lives in __init text (freed after
 * boot) and security_hook_heads is ro_after_init. Hijack the first hook slot
 * of each existing hook list through ksu_patch_text(), keeping the original
 * callback in a trampoline exactly like the 4.19 LKM adaptations do. */
#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 12, 0)
typedef int (*ksu_inode_rename_fn_t)(struct inode *old_dir,
				     struct dentry *old_dentry,
				     struct inode *new_dir,
				     struct dentry *new_dentry);
static ksu_inode_rename_fn_t orig_inode_rename_hook;

static int ksu_inode_rename_wrapper(struct inode *old_dir,
				    struct dentry *old_dentry,
				    struct inode *new_dir,
				    struct dentry *new_dentry)
{
	int ret = orig_inode_rename_hook
			  ? orig_inode_rename_hook(old_dir, old_dentry, new_dir,
						   new_dentry)
			  : 0;
	(void)ksu_inode_rename(old_dir, old_dentry, new_dir, new_dentry);
	return ret;
}
#endif

typedef int (*ksu_task_fix_setuid_fn_t)(struct cred *new,
					const struct cred *old, int flags);
static ksu_task_fix_setuid_fn_t orig_task_fix_setuid_hook;

static int ksu_task_fix_setuid_wrapper(struct cred *new,
				       const struct cred *old, int flags)
{
	int ret = orig_task_fix_setuid_hook
			  ? orig_task_fix_setuid_hook(new, old, flags)
			  : 0;
	if (!ret)
		(void)ksu_task_fix_setuid(new, old, flags);
	return ret;
}

static int ksu_hijack_lsm_slot(struct hlist_head *head, const char *name,
			       void *new_fn, void **orig_fn)
{
	struct security_hook_list *node;
	void *slot;
	void *orig;

	if (!head || !head->first) {
		pr_err("LSM hijack: %s hook list empty\n", name);
		return -ENOENT;
	}
	node = hlist_entry(head->first, struct security_hook_list, list);
	slot = (void *)((char *)node + offsetof(struct security_hook_list, hook));
	orig = *(void **)slot;
	if (!orig) {
		pr_err("LSM hijack: %s slot is NULL\n", name);
		return -EINVAL;
	}
	if (orig_fn)
		*orig_fn = orig;
	pr_info("LSM hijack: %s slot=0x%lx orig=0x%lx new=0x%lx lsm=%s\n", name,
		(unsigned long)slot, (unsigned long)orig,
		(unsigned long)new_fn, node->lsm ? node->lsm : "?");
	if (ksu_patch_text(slot, &new_fn, sizeof(new_fn),
			   KSU_PATCH_TEXT_FLUSH_DCACHE)) {
		pr_err("LSM hijack: ksu_patch_text(%s) failed\n", name);
		if (orig_fn)
			*orig_fn = NULL;
		return -EIO;
	}
	return 0;
}

void __init ksu_lsm_hook_init(void)
{
	int ret = 0;

#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 12, 0)
	ret |= ksu_hijack_lsm_slot(&security_hook_heads.inode_rename,
				   "inode_rename",
				   (void *)ksu_inode_rename_wrapper,
				   (void **)&orig_inode_rename_hook);
#endif
	ret |= ksu_hijack_lsm_slot(&security_hook_heads.task_fix_setuid,
				   "task_fix_setuid",
				   (void *)ksu_task_fix_setuid_wrapper,
				   (void **)&orig_task_fix_setuid_hook);
	if (ret)
		pr_err("LSM hooks initialized with errors (%d)\n", ret);
	else
		pr_info("LSM hooks hijacked successfully.\n");
}
#else
void __init ksu_lsm_hook_init(void)
{
	return;
}
#endif
