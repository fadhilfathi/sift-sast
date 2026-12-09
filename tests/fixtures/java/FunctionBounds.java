// Fixture for java/function_bounds.scm: methods, constructors, annotations, lambdas.
package sample;

public class FunctionBounds {
    public FunctionBounds(int init) {
        int x = init;
    }

    public int plain(int x) {
        return x + 1;
    }

    @Override
    @GetMapping("/items")
    public String annotated(String id) {
        Runnable task = () -> helper(id);
        task.run();
        return id;
    }

    private void helper(String s) {
        Runnable anon = () -> {
            String copy = s;
        };
        anon.run();
    }
}
