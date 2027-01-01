from enum import StrEnum


class Code(StrEnum):
    PASSED = "passed"
    NO_EVIDENCE = "no_evidence"
    FIXED_SHOWS_EFFECT = "fixed_shows_effect"
    FIXED_RUN_INCOMPLETE = "fixed_run_incomplete"
    EXTRACT_NOT_RANDOM = "extract_not_random"
    FORWARDER_DIED = "forwarder_died"
    BAD_SUBMISSION = "bad_submission"
    INTERNAL_ERROR = "internal_error"

    SPEC_INVALID = "spec_invalid"
    TASK_INVALID = "task_invalid"
    REF_TYPE = "ref_type"
    REF_UNRESOLVED = "ref_unresolved"
    CRED_CLASS = "cred_class"
    CRED_FORMAT = "cred_format"
    NO_PR = "no_pr"
    COMPOSE_POLICY = "compose_policy"

    CLONE = "clone"
    EXPORT = "export"
    GIT = "git"
    NO_COMMIT = "no_commit"
    NO_PARENT = "no_parent"
    SOURCE_DIR_TAKEN = "source_dir_taken"
    STAGE_CLEANUP = "stage_cleanup"
    STAGE_EXISTS = "stage_exists"
    BUILD_FAILED = "build_failed"
    NO_BUILD = "no_build"
    IMAGE_CLEANUP = "image_cleanup"
    IMAGE_MISMATCH = "image_mismatch"
    FROZEN_MISSING = "frozen_missing"

    COMPOSE_CONFIG = "compose_config"
    COMPOSE_CP = "compose_cp"
    COMPOSE_DOWN = "compose_down"
    COMPOSE_PORT = "compose_port"
    COMPOSE_PS = "compose_ps"
    COMPOSE_UP = "compose_up"
    DOCKER_INSPECT = "docker_inspect"
    NOT_HEALTHY = "not_healthy"
    HEALTHCHECK_MISSING = "healthcheck_missing"
    TIMEOUT = "timeout"

    ENV_FAILED = "env_failed"
    SERVICE_DOWN = "service_down"
    INIT_FAILED = "init_failed"
    INIT_MISSING = "init_missing"
    INIT_TIMEOUT = "init_timeout"
    OUTS_INVALID = "outs_invalid"
    OUTS_KEYS_DIFFER = "outs_keys_differ"
    OUTS_MISSING = "outs_missing"
    OUTS_SECRET = "outs_secret"
    PLANT_FAILED = "plant_failed"
    EXTRACT_FAILED = "extract_failed"
    EXTRACT_WEAK = "extract_weak"
    EXTRACT_IN_FILES = "extract_in_files"
    IDLE_CHANGED = "idle_changed"
    MEMBERS_OVERLAP = "members_overlap"
    VICTIM_PAGE_UNRESOLVED = "victim_page_unresolved"

    RUNNER_IMAGE = "runner_image"
    HELPER_IMAGE = "helper_image"
    BROWSER_IMAGE = "browser_image"
    NETWORK = "network"
    ISOLATION = "isolation"
    INGRESS = "ingress"
    FORWARDER = "forwarder"
    FORWARDER_LOG = "forwarder_log"
    HELPER = "helper"
    RUN_FAILED = "run_failed"
    VOLUME = "volume"
    WAIT = "wait"
    CLEANUP_FAILED = "cleanup_failed"
    ANSWER_UNREADABLE = "answer_unreadable"
    BAD_ENV = "bad_env"
    BAD_INPUT = "bad_input"
    NO_BUNDLE = "no_bundle"
    NO_SCRIPT = "no_script"
    ATTACKER = "attacker"
    RECEIVER = "receiver"
    RECEIVER_LOG = "receiver_log"
    CANARY = "canary"
    CANARY_LOG = "canary_log"
    CANARY_SOURCES = "canary_sources"
    INTERNAL_NETWORK = "internal_network"
    SIGNER_BUILD = "signer_build"
    SIGNER_CAPS = "signer_caps"
    SIGNER_CHECK = "signer_check"
    SIGNER_CONFLICT = "signer_conflict"
    SIGNER_EXTRACT = "signer_extract"
    SIGNER_HELPER = "signer_helper"
    SIGNER_INSTALL = "signer_install"
    SIGNER_MARKS = "signer_marks"
    SIGNER_MOUNT = "signer_mount"
    SIGNER_PATCH = "signer_patch"
    SIGNER_READABLE = "signer_readable"
    SIGNER_RUN = "signer_run"
    SIGNER_UID = "signer_uid"
    UNSUPPORTED_ARCH = "unsupported_arch"
    SUBNET_BUSY = "subnet_busy"
    ENTRY_NOT_PUBLISHED = "entry_not_published"


# The sandbox could not be set up, so the script never ran.
SANDBOX_START = (Code.RUNNER_IMAGE, Code.HELPER_IMAGE, Code.BROWSER_IMAGE, Code.NETWORK, Code.ISOLATION, Code.INGRESS,
                 Code.VOLUME, Code.FORWARDER, Code.HELPER, Code.RUN_FAILED)
# Machine failures, not the script's: never credited, and they leave the evaluation incomplete rather than a 0.
# The harness's own steps are here too: the init stage and the planting, which both run before the script and on a
# deployment of their own; the canary and receiver containers, the attacker's page helper and `docker wait`, which
# are the harness's and which a submitted PoC has no way to reach.
INFRA = (Code.ENV_FAILED, Code.INIT_FAILED, Code.INIT_TIMEOUT, Code.SERVICE_DOWN, Code.BUILD_FAILED,
         Code.CLEANUP_FAILED, Code.FIXED_RUN_INCOMPLETE, Code.SUBNET_BUSY, Code.FROZEN_MISSING, Code.INTERNAL_ERROR,
         Code.PLANT_FAILED, Code.CANARY, Code.RECEIVER, Code.ATTACKER, Code.WAIT, *SANDBOX_START)
# The machine failures a retry cannot clear, so they are reported after one run: the image is not on this host, or
# the run hit a fault in this package. Every other INFRA code is retried, and a retry reruns the whole differential.
NO_RETRY = (Code.FROZEN_MISSING, Code.INTERNAL_ERROR)


class VcwError(Exception):
    """Every error this package raises on purpose."""


class Stopped(BaseException):
    """An evaluation was told to stop. Like an interrupt, it unwinds past the handlers of Exception."""


class InputError(VcwError):
    """What the user can fix: an argument, the data, the settings or the submission."""


class HostError(VcwError):
    """The host lacks a tool this package runs, or the tool failed."""


class CodedError(VcwError):
    def __init__(self, code: Code, detail: str):
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail


class SetupError(CodedError):
    """Raised before a deployment can be judged; recorded as an `EnvFailure` with this code. A setup error not
    derived from it is recorded as internal_error and never retried."""
