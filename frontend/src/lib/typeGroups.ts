/**
 * Cloud resource types grouped for the Type filter (a group ticks all its types at once) and for the
 * dashboard tiles. Mirrors ASSET_GROUPS in backend/app/services/dashboards.py, so a dashboard segment and the
 * list it opens describe the same set of resources.
 */
export interface TypeGroup {
  id: string;
  label: string;
  /** Heading it is listed under in the filter popover. */
  section: string;
  types: string[];
}

export const TYPE_GROUPS: TypeGroup[] = [
  { id: "databases", label: "Databases", section: "Data stores", types: ["sql_server", "sql_database", "sql_managed_instance", "postgresql_server", "mysql_server", "cosmos_account", "redis_cache", "rds_instance", "cloud_sql_instance"] },
  { id: "storage", label: "Storage", section: "Data stores", types: ["storage_account", "s3_bucket", "gcs_bucket"] },
  { id: "secrets", label: "Key vaults", section: "Data stores", types: ["key_vault", "kms_key", "gcp_kms_key"] },
  { id: "vms", label: "Virtual machines", section: "Compute and apps", types: ["vm", "vmss", "ec2_instance", "gce_instance"] },
  { id: "functions", label: "Web and function apps", section: "Compute and apps", types: ["web_app", "function_app", "lambda_function", "cloud_function", "cloud_run_service", "app_service_plan"] },
  { id: "kubernetes", label: "Kubernetes", section: "Compute and apps", types: ["aks_cluster", "eks_cluster", "gke_cluster", "pod"] },
];

/** Every type of the "Data stores" groups (Exposed data stores on the dashboard). */
export const DATA_STORE_TYPES = TYPE_GROUPS.filter((g) => g.section === "Data stores").flatMap((g) => g.types);

/** The groups in the shape the multi-select filter takes. */
export const TYPE_FILTER_GROUPS = TYPE_GROUPS.map((g) => ({ id: g.id, label: g.label, section: g.section, values: g.types }));
