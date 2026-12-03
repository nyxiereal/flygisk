pub fn string(input: &str) -> String {
    let mut output = String::with_capacity(input.len() + 2);
    output.push('"');
    for c in input.chars() {
        match c {
            '"' => output.push_str("\\\""),
            '\\' => output.push_str("\\\\"),
            '\n' => output.push_str("\\n"),
            '\r' => output.push_str("\\r"),
            '\t' => output.push_str("\\t"),
            c if c < '\u{20}' => output.push_str(&format!("\\u{:04x}", c as u32)),
            c => output.push(c),
        }
    }
    output.push('"');
    output
}

pub fn object(fields: &[(&str, String)]) -> String {
    format!(
        "{{{}}}",
        fields
            .iter()
            .map(|(key, value)| format!("{}:{value}", string(key)))
            .collect::<Vec<_>>()
            .join(",")
    )
}

pub fn array(values: impl IntoIterator<Item = String>) -> String {
    format!("[{}]", values.into_iter().collect::<Vec<_>>().join(","))
}

pub fn error(message: &str) -> String {
    object(&[("error", string(message))])
}
pub fn ok() -> String {
    "{\"ok\":true}".to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn escapes_every_control_byte_and_preserves_unicode() {
        assert_eq!(
            string("\"\\\n\r\t\0\u{8} książka"),
            "\"\\\"\\\\\\n\\r\\t\\u0000\\u0008 książka\""
        );
        for value in 0u8..32 {
            assert!(!string(&(value as char).to_string()).bytes().any(|b| b < 32));
        }
        assert_eq!(
            object(&[("a\"", array([string("x"), "1".into()]))]),
            "{\"a\\\"\":[\"x\",1]}"
        );
    }
}
