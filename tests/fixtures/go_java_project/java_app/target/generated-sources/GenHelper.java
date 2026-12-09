package com.example.gen;

import com.example.UserService;

public class GenHelper {
    public void callService() throws Exception {
        new UserService().executeQuery("gen");
    }
}
