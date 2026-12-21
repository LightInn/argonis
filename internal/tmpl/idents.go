package tmpl

import (
	"fmt"
	"io/fs"
	"slices"
	"text/template/parse"
)

// Identifiers renvoie, triés, les noms que les gabarits de fsys (motif pattern) lisent sur une
// valeur : {{.A.B}}, {{$x.C}}, {{(f).D}}. Champs et méthodes confondus : seul le type dira
// lesquels sont des méthodes (internal/web/gen).
func Identifiers(fsys fs.FS, pattern string) ([]string, error) {
	files, err := fs.Glob(fsys, pattern)
	if err != nil {
		return nil, err
	}
	names := map[string]bool{}
	for _, f := range files {
		b, err := fs.ReadFile(fsys, f)
		if err != nil {
			return nil, err
		}
		t := parse.New(f)
		t.Mode = parse.SkipFuncCheck
		trees := map[string]*parse.Tree{}
		if _, err := t.Parse(string(b), "{{", "}}", trees); err != nil {
			return nil, err
		}
		for _, tr := range trees {
			if err := walk(tr.Root, names); err != nil {
				return nil, fmt.Errorf("%s : %w", f, err)
			}
		}
	}
	out := make([]string, 0, len(names))
	for n := range names {
		out = append(out, n)
	}
	slices.Sort(out)
	return out, nil
}

func walk(n parse.Node, names map[string]bool) error {
	kids, err := children(n, names)
	if err != nil {
		return err
	}
	for _, k := range kids {
		if err := walk(k, names); err != nil {
			return err
		}
	}
	return nil
}

// children note les noms lus par le nœud et renvoie ses enfants.
func children(n parse.Node, names map[string]bool) ([]parse.Node, error) {
	switch n := n.(type) {
	case *parse.ListNode:
		if n != nil {
			return n.Nodes, nil
		}
	case *parse.ActionNode:
		return []parse.Node{n.Pipe}, nil
	case *parse.PipeNode:
		return pipeKids(n), nil
	case *parse.CommandNode:
		return n.Args, nil
	case *parse.FieldNode:
		add(names, n.Ident)
	case *parse.VariableNode:
		add(names, n.Ident[1:])
	case *parse.ChainNode:
		add(names, n.Field)
		return []parse.Node{n.Node}, nil
	case *parse.IfNode:
		return branchKids(&n.BranchNode), nil
	case *parse.RangeNode:
		return branchKids(&n.BranchNode), nil
	case *parse.WithNode:
		return branchKids(&n.BranchNode), nil
	case *parse.TemplateNode:
		return []parse.Node{n.Pipe}, nil
	case nil, *parse.BreakNode, *parse.ContinueNode, *parse.TextNode, *parse.CommentNode, *parse.DotNode,
		*parse.NilNode, *parse.BoolNode, *parse.NumberNode, *parse.StringNode, *parse.IdentifierNode:
	default:
		return nil, fmt.Errorf("nœud de gabarit inconnu %T", n)
	}
	return nil, nil
}

func pipeKids(n *parse.PipeNode) []parse.Node {
	if n == nil {
		return nil
	}
	kids := make([]parse.Node, 0, len(n.Cmds))
	for _, c := range n.Cmds {
		kids = append(kids, c)
	}
	return kids
}

func branchKids(n *parse.BranchNode) []parse.Node {
	return []parse.Node{n.Pipe, n.List, n.ElseList}
}

func add(names map[string]bool, idents []string) {
	for _, i := range idents {
		names[i] = true
	}
}
