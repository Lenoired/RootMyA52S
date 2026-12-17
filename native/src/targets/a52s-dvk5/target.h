#ifndef TARGET_H
#define TARGET_H

#define TARGET_MODEL "SM-A528B"
#define TARGET_FINGERPRINT \
  "samsung/a52sxqxx/a52sxq:13/TP1A.220624.014/A528BXXU1DVK5:user/release-keys"
#define TARGET_KERNEL_RELEASE "5.4.147-qgki-25280849-abA528BXXU1DVK5"

/* 39-bit user VA space: TASK_SIZE - 1 */
#define TARGET_USER_DS 0x0000007fffffffffULL

/* task_struct layout from the matching 5.4.147 Samsung source + defconfig.
 * sizeof(struct task_struct) = 0xfc0; thread_info is embedded at offset 0. */
#define TARGET_TASK_STRIDE 0xfc0
#define TARGET_TASK_ADDR_LIMIT 0x8
#define TARGET_TASK_STATE 0x28
#define TARGET_TASK_REAL_CRED 0x800
#define TARGET_TASK_CRED 0x808
#define TARGET_TASK_COMM 0x818
#define TARGET_TASK_TASKS 0x550
#define TARGET_TASK_PID 0x650
#define TARGET_TASK_TGID 0x654
#define TARGET_TASK_GROUP_LEADER 0x690
#define TARGET_TASK_SECURITY 0xb18
#define TARGET_TASK_FAKE_SEC 0xb20
#define TARGET_TASK_CPU_CONTEXT 0xb80
#define TARGET_TASK_FPSIMD 0xbf0
#define TARGET_CRED_SECURITY 0x78

#define TARGET_CRED_IDS 0x04
#define TARGET_CRED_CAPS 0x30
#define TARGET_CAP_LAST_CAP 37

/* Not used by the credential-alias route.  Kept zero so that the SELinux
 * hijack is skipped when SEC_PERMISSIVE=0. */
#define TARGET_KERNEL_TEXT_VA 0ULL
#define TARGET_SELINUX_STATE_OFF 0ULL
#define TARGET_SELINUX_WORD 0U
#define TARGET_SWITCH_CONTINUATION_OFF 0ULL
#define TARGET_GADGET_STORE_OFF 0ULL
#define TARGET_GADGET_SWITCH_RETURN_OFF 0ULL

#ifndef TARGET_ROOT_METHOD
#define TARGET_ROOT_METHOD TARGET_ROOT_METHOD_CRED_ALIAS
#endif
#define TARGET_QSEE_CONTEXT NULL

#endif
