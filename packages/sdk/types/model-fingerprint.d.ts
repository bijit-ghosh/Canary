export interface WeightsFile {
  /** Relative path with forward slashes. */
  path: string;
  sha256: string;
  size: number;
}

export interface WeightsFingerprint {
  /** SHA-256 over `manifest`: the value to register and attest. */
  digest: string;
  fileCount: number;
  files: WeightsFile[];
  /** "<sha256>  <path>\n" per file, sorted by the UTF-8 bytes of the path. */
  manifest: string;
}

/** Fingerprint every regular file under a directory of open model weights. */
export function fingerprintWeights(directory: string, options?: { include?: (path: string) => boolean }): Promise<WeightsFingerprint>;
