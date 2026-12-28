///|
// Both paths build and retain the same rows. Parameter generation, parsing
// and assertions are outside the timed loops.
test "M13.1 #valtype rows, 32 seeded domains (8192 TCP packets)" (it : @bench.T) {
  let cases = m13_generated()
  it.bench(name="M11 scalar reference", fn() {
    for sample in cases {
      it.keep(sample.enumerate(m13_reference).unwrap())
    }
  })
  it.bench(name="M13 actions only", fn() {
    for sample in cases {
      it.keep(sample.rows())
    }
  })
}
