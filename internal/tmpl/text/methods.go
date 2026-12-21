// Package template : text/template de la bibliothèque standard, recopié par go generate
// ./internal/tmpl (voir ce paquet) ; ce fichier-ci est propre à Argonis.
package template

import (
	"reflect"
	"runtime"
	"strings"
	"sync"
)

// Les méthodes que les gabarits appellent ({{.Counts.Total}}) sont inscrites ici d'avance,
// au lieu d'être cherchées par reflect.Value.MethodByName : voir internal/tmpl. Une méthode
// non inscrite est introuvable, comme un champ absent (« can't evaluate field »).

var (
	methodsMu sync.RWMutex
	methods   = map[reflect.Type]map[string]reflect.Value{}
)

// MissingMethod est appelé, s'il est posé (tests), pour chaque nom lu par un gabarit qui n'est
// pas une méthode inscrite du type : un champ, ou une méthode oubliée.
var MissingMethod func(recv reflect.Value, name string)

// Methods inscrit des expressions de méthode, (*T).M ou T.M : {{.M}} les appelle sur une
// valeur de type T ou *T, comme text/template le fait d'une méthode.
func Methods(fs ...any) {
	methodsMu.Lock()
	defer methodsMu.Unlock()
	for _, f := range fs {
		v := reflect.ValueOf(f)
		if v.Kind() != reflect.Func || v.Type().NumIn() == 0 {
			panic("template.Methods : expression de méthode attendue, (*T).M ou T.M")
		}
		name := runtime.FuncForPC(v.Pointer()).Name()
		name = strings.TrimSuffix(name[strings.LastIndexByte(name, '.')+1:], "-fm")
		recv := v.Type().In(0)
		if methods[recv] == nil {
			methods[recv] = map[string]reflect.Value{}
		}
		methods[recv][name] = v
	}
}

// methodByName : la méthode inscrite name de ptr, liée à ptr, comme ptr.MethodByName(name).
// Méthodes de *T pour un pointeur (celles de T comprises), de T pour une valeur.
func methodByName(ptr reflect.Value, name string) reflect.Value {
	if ptr.Kind() == reflect.Interface {
		if ptr.IsNil() {
			return reflect.Value{}
		}
		ptr = ptr.Elem()
	}
	methodsMu.RLock()
	f, ok := methods[ptr.Type()][name]
	recv := ptr
	if !ok && ptr.Kind() == reflect.Pointer {
		f, ok = methods[ptr.Type().Elem()][name]
		recv = reflect.Value{} // déréférencé à l'appel : un pointeur nil échoue alors, comme avant
	}
	methodsMu.RUnlock()
	if !ok {
		if MissingMethod != nil {
			MissingMethod(ptr, name)
		}
		return reflect.Value{}
	}
	ft := f.Type()
	in := make([]reflect.Type, ft.NumIn()-1)
	for i := range in {
		in[i] = ft.In(i + 1)
	}
	out := make([]reflect.Type, ft.NumOut())
	for i := range out {
		out[i] = ft.Out(i)
	}
	return reflect.MakeFunc(reflect.FuncOf(in, out, ft.IsVariadic()), func(args []reflect.Value) []reflect.Value {
		r := recv
		if !r.IsValid() {
			r = ptr.Elem() // panique sur nil : rattrapée par safeCall, comme l'appel d'origine
		}
		argv := append([]reflect.Value{r}, args...)
		if ft.IsVariadic() {
			return f.CallSlice(argv)
		}
		return f.Call(argv)
	})
}
