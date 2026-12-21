use std::net::IpAddr;

pub fn public(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v) => {
            !matches!(
                v.octets(),
                [0 | 10 | 127 | 224.., ..]
                    | [100, 64..=127, ..]
                    | [169, 254, ..]
                    | [172, 16..=31, ..]
                    | [192, 0, 0, _]
                    | [192, 88, 99, _]
                    | [192, 168, ..]
                    | [198, 18 | 19, ..]
            ) && !v.is_documentation()
        }
        IpAddr::V6(v) => {
            matches!(v.segments()[0], 0x2000..=0x3fff)
                && !matches!(
                    v.segments(),
                    [0x2001, 0..=0x1ff | 0xdb8, ..] | [0x2002 | 0x3fff, ..]
                )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mapped_addresses_follow_the_ipv4_policy() {
        for text in ["::ffff:10.1.2.3", "192.168.1.1", "fc00::1", "2001:db8::1"] {
            assert!(!public(text.parse().unwrap()));
        }
        assert!(public("::ffff:1.1.1.1".parse().unwrap()));
        assert!(public("2606:4700:4700::1111".parse().unwrap()));
    }
}
