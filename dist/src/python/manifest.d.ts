import { type TomlTable } from "./toml.js";
export declare const UNSUPPORTED_PY_LOCKS: readonly string[];
export declare const PY_MANIFESTS: readonly string[];
/** uv.lock, by folded name. */
export declare const isUvLockName: (name: string) => boolean;
/** pylock.toml or pylock.<name>.toml (PEP 751's file name rule), by folded name. */
export declare const isPylockFileName: (name: string) => boolean;
/** A PEP 723 script lock recognisable by its own name: <script>.py.lock or <script>.pyw.lock. */
export declare const isScriptLockName: (name: string) => boolean;
/** A lock format soak does not read yet. */
export declare const isUnsupportedPyLock: (name: string) => boolean;
/** pyproject.toml, setup.py, setup.cfg or Pipfile. */
export declare const isPyManifestName: (name: string) => boolean;
/** A script by its name: *.py or *.pyw. */
export declare const isScriptName: (name: string) => boolean;
/** pip's configuration file names (pip.conf on Unix and macOS, pip.ini on Windows). */
export declare const isPipConfName: (name: string) => boolean;
/** uv's configuration file name. */
export declare const isUvTomlName: (name: string) => boolean;
/**
 * A requirements file by name. `rel` is the "/"-separated path relative to the root; a directory named requirements
 * at any depth above the file makes every .txt under it one.
 */
export declare function isRequirementsName(rel: string): boolean;
/** A file discovery's content pass never reads as a script or requirements file (diff's content rule follows it). */
export declare const ownReader: (name: string) => boolean;
/** Any name discovery reads as a Python lock, manifest or requirements file (not scripts, which are found by name or content). */
export declare function isPythonInputName(name: string, rel: string): boolean;
/** The directory of a root-relative path, "." for the root. */
export declare const dirOf: (rel: string) => string;
/** Does a parsed pyproject.toml declare dependencies an install would fetch? See the module comment. */
export declare function pyprojectDeclares(doc: TomlTable): boolean;
/**
 * Does a setup.cfg declare dependencies? Read as setuptools reads it (configparser: "=" or ":" separates a key from its
 * value, keys are case-insensitive), but over-inclusively: a key in any section counts, so a section name written
 * oddly cannot hide one; and a text that holds a character the line reader does not model (PY_READS_DIFFERENTLY:
 * `install_requires\f= idna`) declares whenever such a key's name appears in it at all (configparser reads keys and
 * section names as written, so no other text can be one).
 */
export declare function setupCfgDeclares(text: string): boolean;
