use useful_test_support::screen::TerminalModel;

#[test]
fn two_renderings_of_one_screen_are_equal() {
    let draw = |bytes: &[u8]| {
        let mut model = TerminalModel::new(4, 12);
        model.process(bytes);
        assert!(model.unhandled().is_empty(), "{:?}", model.unhandled());
        model.screen()
    };

    let changed_cells = draw(b"\x1b[2;2HAlpha\x1b[3;2H\x1b[7mBravo\x1b[m\x1b[H");
    let full_redraw =
        draw(b"\x1b[2J\x1b[H\x1b[B\x1b[CAlpha was\x1b[4D\x1b[K\n\r \x1b[7mBravo\x1b[m\x1b[H");
    let one_changed_style = draw(b"\x1b[2;2HAlpha\x1b[3;2H\x1b[7mBrav\x1b[mo\x1b[H");

    assert_eq!(changed_cells, full_redraw);
    assert_ne!(changed_cells, one_changed_style);
}

#[test]
fn model_rejects_unsupported_output_across_reads() {
    let mut model = TerminalModel::new(4, 12);
    model.process(b"\x1b[5");
    model.process(b"9m");
    assert!(model.unhandled().is_empty(), "{:?}", model.unhandled());

    for sequence in [
        b"\x1b[59 m".as_slice(),
        b"\x1b[1;59m",
        b"\x1b[58;5;12m",
        b"\x1bPq~\x9c",
        b"\x1b_hidden\x1b[H",
    ] {
        let mut model = TerminalModel::new(4, 12);
        model.process(&sequence[..1]);
        model.process(&sequence[1..]);
        assert!(!model.unhandled().is_empty(), "accepted {sequence:?}");
    }
}
