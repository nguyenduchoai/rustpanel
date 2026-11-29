pub fn is_safe_site_relative_file_path(rel_path: &str) -> bool {
    if rel_path.is_empty()
        || rel_path.len() > 240
        || rel_path == "."
        || rel_path.starts_with('/')
        || rel_path.ends_with('/')
        || rel_path.contains("..")
        || rel_path.contains('\\')
        || rel_path.contains('\0')
    {
        return false;
    }
    if rel_path == ".git"
        || rel_path.starts_with(".git/")
        || rel_path
            .split('/')
            .any(|seg| seg.is_empty() || seg == "." || seg == ".." || seg == ".git")
    {
        return false;
    }
    rel_path
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '/'))
}
