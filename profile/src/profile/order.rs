pub fn delay_order(delays: &[i32], groups: &[u8], sizes: &[u32]) -> Option<Vec<u32>> {
    if delays.len() != groups.len() {
        return None;
    }
    let mut order = Vec::with_capacity(delays.len());
    for &size in sizes {
        let base = order.len();
        let end = base.checked_add(size as usize)?;
        let values = delays.get(base..end)?;
        let flags = groups.get(base..end)?;
        order.extend(0..size);
        order[base..].sort_by_key(|&index| {
            let i = index as usize;
            let priority = match values[i] {
                1.. => 0,
                0 => 1,
                -1 => 2,
                _ => 3,
            };
            (priority, values[i], flags[i] == 0)
        });
    }
    (order.len() == delays.len()).then_some(order)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ties_keep_group_priority_and_original_order_with_local_indices() {
        assert_eq!(
            delay_order(
                &[0, -1, -2, 20, 20, 20, 12, 3],
                &[0, 0, 0, 0, 1, 0, 0, 0],
                &[6, 0, 2]
            ),
            Some(vec![4, 3, 5, 0, 1, 2, 1, 0])
        );
        assert_eq!(delay_order(&[1], &[], &[1]), None);
        assert_eq!(delay_order(&[1], &[0], &[0]), None);
        assert_eq!(delay_order(&[1], &[0], &[u32::MAX]), None);
    }
}
