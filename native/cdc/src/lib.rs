use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyBytesMethods};

fn scan(data: &[u8], gear: &[u64; 256], sizes: (usize, usize, usize), masks: (u64, u64)) -> Vec<usize> {
    let (minimum, normal, maximum) = sizes;
    let mut cuts = Vec::new();
    let mut start = 0;
    while data.len() - start > minimum {
        let end = (start + maximum).min(data.len());
        let transition = (start + normal).min(end);
        let mut next = end;
        let mut rolling = 0u64;
        for (position, byte) in data.iter().enumerate().take(end).skip(start + minimum) {
            rolling = rolling.wrapping_shl(1).wrapping_add(gear[*byte as usize]);
            let mask = if position < transition { masks.0 } else { masks.1 };
            if rolling & mask == 0 {
                next = position;
                break;
            }
        }
        cuts.push(next);
        start = next;
    }
    if start < data.len() {
        cuts.push(data.len());
    }
    cuts
}

#[pyfunction]
fn cut_points(
    py: Python<'_>,
    data: &Bound<'_, PyBytes>,
    gear: Vec<u64>,
    sizes: (usize, usize, usize),
    masks: (u64, u64),
) -> PyResult<Vec<usize>> {
    let bytes = data.as_bytes();
    let (minimum, normal, maximum) = sizes;
    if bytes.len() > 10 * 1024 * 1024 || minimum == 0 || minimum > normal || normal > maximum || maximum > 8192 {
        return Err(PyValueError::new_err("Invalid CDC input or sizes"));
    }
    let gear: [u64; 256] = gear.try_into().map_err(|_| PyValueError::new_err("Invalid CDC gear table"))?;
    Ok(py.detach(|| scan(bytes, &gear, sizes, masks)))
}

#[pymodule]
fn _rootsentinel_cdc(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add_function(wrap_pyfunction!(cut_points, module)?)?;
    Ok(())
}
