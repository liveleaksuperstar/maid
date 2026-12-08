from maid import bottomup
from maid.binary import Insn


def call(at, to):
    return Insn(at, 5, f"call {to:#x}", "call", "call", to)


def test_heights_leaves_first_and_recursion_shares_a_height():
    # main -> a -> leaf; a <-> b (mutual recursion); b -> leaf
    edges = {1: {2}, 2: {3, 4}, 3: {2, 4}, 4: set()}
    h = bottomup.heights(edges)
    assert h[4] == 0
    assert h[2] == h[3] == 1
    assert h[1] == 2


def test_heights_deep_chain_has_no_recursion_limit():
    n = 5000
    edges = {i: {i + 1} for i in range(n)}
    edges[n] = set()
    assert bottomup.heights(edges)[0] == n


def test_call_edges_map_calls_to_their_functions():
    funcs = [(0x100, 0x110), (0x110, 0x120), (0x120, 0x130)]
    sweep = {".text": [call(0x100, 0x110), call(0x105, 0x120), call(0x112, 0x110), call(0x125, 0x999)]}
    assert bottomup.call_edges(sweep, funcs) == {0x100: {0x110, 0x120}, 0x110: set(), 0x120: set()}


def test_modules_cut_where_no_neighbour_calls_across():
    los = list(range(10))
    edges = {0: {1}, 1: {2}, 2: set(), 3: set(), 4: {5}, 5: {6}, 6: set(), 7: {8}, 8: {9}, 9: set()}
    mods = bottomup.modules(los, edges, lo_size=3, hi_size=16)
    assert sum(mods, []) == los
    assert mods == [[0, 1, 2, 3], [4, 5, 6], [7, 8, 9]]  # the lone function joins its neighbour
    assert all(len(m) >= 3 for m in mods)


def test_modules_split_large_pieces_at_the_weakest_boundary():
    los = list(range(40))
    edges = {i: {i + 1} for i in range(39)}
    edges[39] = set()
    edges[19] = set()  # the chain is broken nowhere, but 19->20 is missing: the cut belongs there
    edges[18] = {19, 20}
    mods = bottomup.modules(los, edges, lo_size=3, hi_size=16)
    assert sum(mods, []) == los
    assert all(3 <= len(m) <= 16 for m in mods)


def test_chunks_and_rank():
    assert bottomup.chunks(list(range(5)), 2) == [[0, 1], [2, 3], [4]]
    order = sorted(["a calls b at 0x1 [kind=relation; cites x]", "a decrypts [kind=behavior; cites x]",
                    "a makes no direct calls [kind=behavior; cites x]", "a is AES [kind=identity; cites x]"],
                   key=bottomup.rank)
    assert order[0].startswith("a is AES") and order[1].startswith("a decrypts")
    assert "no direct calls" in order[-1]


class Store:
    def __init__(self, texts):
        self.t = texts

    def get(self, e):
        return {"ev_id": e, "text": self.t[e]} if e in self.t else None


def test_ranked_lets_members_take_turns_and_drops_mechanical_last():
    st = Store({"a1": "f is AES [kind=identity; c]", "a2": "f decrypts [kind=behavior; c]",
                "a3": "f treats rdi as a pointer to a structure or array [kind=hypothesis; c]",
                "b1": "g sends [kind=behavior; c]", "b2": "In g, when rax == 0 it goes to 0x1 [kind=behavior; c]"})
    assert bottomup.ranked(st, [["a3", "a2", "a1"], ["b2", "b1"]], 3) == ["a1", "a2", "b1"]
    assert bottomup.salient(st.t["b1"]) and not bottomup.salient(st.t["b2"]) and not bottomup.salient(st.t["a3"])
